"""Global admin can accept a member sign-up that never opened the confirmation mail.

Chair and global admins also see the university address on the user list, the user page and the CSV.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import func, select, update

from app.db import read_session, write_session
from app.models import AdminUser, AuditLog, Chair, PendingRegistration, User, UserSession
from app.services import login, passwords, registration
from app.services.errors import Conflict, Forbidden, InvalidInput, InvalidToken, NotFound
from app.timeutil import utcnow
from tests import factories
from tests.admin_support import fast_hasher, login_as, make_real_admin, new_client  # noqa: F401

PASSWORD = "a-long-enough-password"


def _pending(db, chair, **over):
    n = over.pop("n", "erika")
    with write_session() as w:
        return registration.begin_member(
            w, username=over.pop("username", n), display_name=over.pop("display_name", "Erika Muster"),
            chair_id=chair.id, email=over.pop("email", f"{n}@tum.de"), password=PASSWORD, privacy_ack=True,
            ip="203.0.113.7", **over)


def test_accept_creates_a_verified_member_without_a_session(db, chair, global_admin):
    pending = _pending(db, chair)
    with write_session() as w:
        user = registration.accept_member(w, pending.pending_id, admin=global_admin, ip="203.0.113.9")
        signed_in = login.authenticate(w, "erika", PASSWORD, ip="203.0.113.9")
        assert signed_in.id == user.id
    db.rollback()
    stored = db.get(User, user.id)
    assert stored.email == "erika@tum.de" and stored.verified_at is not None and stored.username == "erika"
    assert passwords.verify_password(stored.password_hash, PASSWORD)
    assert db.get(PendingRegistration, pending.pending_id).consumed_at is not None
    assert db.scalar(select(func.count()).select_from(UserSession)) == 0
    with pytest.raises(InvalidToken):
        registration.confirm_member(db, pending.token)
    with read_session() as r:
        listed = registration.list_pending_members(r)
    assert listed == []
    blob = " ".join(str(a.meta) for a in db.scalars(select(AuditLog)))
    assert pending.token not in blob and PASSWORD not in blob and "erika@tum.de" not in blob


def test_accept_works_after_the_mail_link_expired(db, chair, global_admin):
    pending = _pending(db, chair, n="late")
    past = utcnow() - timedelta(minutes=5)
    with write_session() as w:
        w.execute(update(PendingRegistration).where(PendingRegistration.id == pending.pending_id)
                  .values(expires_at=past))
    with pytest.raises(InvalidToken):
        with write_session() as w:
            registration.confirm_member(w, pending.token)
    with write_session() as w:
        user = registration.accept_member(w, pending.pending_id, admin=global_admin)
    db.rollback()
    assert db.get(User, user.id).email == "late@tum.de"

    other = _pending(db, chair, n="later")
    with write_session() as w:
        w.execute(update(PendingRegistration).where(PendingRegistration.id == other.pending_id)
                  .values(expires_at=past))
    with read_session() as r:
        (row,) = registration.list_pending_members(r)
    assert row.email == "later@tum.de" and row.link_expired is True and row.username == "later"


def test_accept_refuses_taken_name_or_address_and_leaves_the_signup(db, chair, global_admin):
    pending = _pending(db, chair, n="taken")
    factories.make_member(db, "Already", chair, username="taken", email="someone-else@tum.de")
    with pytest.raises(Conflict) as taken_name:
        with write_session() as w:
            registration.accept_member(w, pending.pending_id, admin=global_admin)
    assert taken_name.value.context["reason"] == registration.REASON_USERNAME_TAKEN
    db.rollback()
    assert db.get(PendingRegistration, pending.pending_id).consumed_at is None
    db.rollback()  # end the read snapshot before the next writer

    other = _pending(db, chair, n="mailused", username="mailused")
    db.rollback()
    factories.make_member(db, "Has Mail", chair, username="hasmail", email="mailused@tum.de")
    with pytest.raises(Conflict) as taken_mail:
        with write_session() as w:
            registration.accept_member(w, other.pending_id, admin=global_admin)
    assert taken_mail.value.context["reason"] == registration.REASON_EMAIL_TAKEN
    db.rollback()
    assert db.get(PendingRegistration, other.pending_id).consumed_at is None


def test_accept_refuses_guests_chair_admins_and_a_deactivated_chair(db, chair, global_admin, chair_admin):
    member = factories.make_member(db, "Sponsor", chair, username="sponsor", email="sponsor@tum.de")
    with write_session() as w:
        guest = registration.begin_guest(
            w, username="gast", display_name="Gast", password=PASSWORD, sponsor_email=member.email,
            privacy_ack=True, ip="203.0.113.8")
    with pytest.raises(NotFound):
        with write_session() as w:
            registration.accept_member(w, guest.pending_id, admin=global_admin)
    db.rollback()
    assert db.get(PendingRegistration, guest.pending_id).consumed_at is None
    db.rollback()

    pending = _pending(db, chair, n="chaironly")
    with pytest.raises(Forbidden):
        with write_session() as w:
            registration.accept_member(w, pending.pending_id, admin=w.get(AdminUser, chair_admin.id))
    db.rollback()

    with write_session() as w:
        w.get(Chair, chair.id).active = False
    with pytest.raises(InvalidInput):
        with write_session() as w:
            registration.accept_member(w, pending.pending_id, admin=w.get(AdminUser, global_admin.id))
    db.rollback()
    assert db.get(PendingRegistration, pending.pending_id).consumed_at is None


def test_pending_page_is_global_only_and_accepts_over_http(app, db, chair, other_chair):
    pending = _pending(db, chair, n="web", display_name="Web Signup")
    head_id, _ = make_real_admin(username="head")
    group_id, _ = make_real_admin(role="chair", chairs=[chair], username="group")
    head, group = new_client(app), new_client(app)
    head_csrf = login_as(head, head_id)
    login_as(group, group_id)

    assert group.get("/admin/registrations", follow_redirects=False).status_code == 403
    assert 'href="/admin/registrations"' not in group.get("/admin/users").text
    refused = group.post(f"/admin/registrations/{pending.pending_id}/accept",
                         data={"csrf_token": "nope"}, follow_redirects=False)
    assert refused.status_code == 403
    db.rollback()
    assert db.get(PendingRegistration, pending.pending_id).consumed_at is None

    clash = _pending(db, other_chair, username="web-again", email="web@tum.de", display_name="Second Try")
    page = head.get("/admin/registrations")
    assert page.status_code == 200
    assert "No guest requests are waiting." in page.text
    assert page.text.count("web@tum.de") >= 2 and "Web Signup" in page.text and "Second Try" in page.text
    assert chair.short_name in page.text and other_chair.short_name in page.text
    assert 'href="/admin/registrations"' in head.get("/admin").text
    done = head.post(f"/admin/registrations/{pending.pending_id}/accept",
                     data={"csrf_token": head_csrf}, follow_redirects=False)
    assert done.status_code == 303 and "msg=registration_accepted" in done.headers["location"]
    db.rollback()
    assert db.scalar(select(User).where(User.username == "web")).verified_at is not None
    still = head.get("/admin/registrations").text
    assert "Second Try" in still and "Web Signup" not in still

    blocked = head.post(f"/admin/registrations/{clash.pending_id}/accept",
                        data={"csrf_token": head_csrf}, follow_redirects=False)
    assert blocked.status_code == 303 and "err=registration_email_taken" in blocked.headers["location"]
    db.rollback()
    assert db.get(PendingRegistration, clash.pending_id).consumed_at is None


def test_pending_page_lists_open_guest_requests(app, db, chair):
    sponsor = factories.make_member(db, "Sponsor Sam", chair, username="sponsor-sam", email="sponsor.sam@tum.de")
    with write_session() as w:
        guest = registration.begin_guest(
            w, username="gast-ina", display_name="Gast Ina", password=PASSWORD, sponsor_email=sponsor.email,
            privacy_ack=True, ip="203.0.113.8")
    head_id, _ = make_real_admin(username="head-guests")
    head = new_client(app)
    login_as(head, head_id)
    page = head.get("/admin/registrations").text
    assert "Guest requests" in page and "Gast Ina" in page and "gast-ina" in page
    assert "Sponsor Sam" in page and "sponsor.sam@tum.de" in page
    assert f'href="/admin/users/{sponsor.id}"' in page
    assert f"/admin/registrations/{guest.pending_id}/accept" not in page
    with read_session() as r:
        (row,) = registration.list_pending_guests(r)
        assert registration.list_pending_members(r) == []
    assert row.sponsor_email == "sponsor.sam@tum.de" and row.chair_short_name == chair.short_name
    assert row.link_expired is False
    with write_session() as w:
        registration.approve_guest(w, guest.token)
    with read_session() as r:
        assert registration.list_pending_guests(r) == []
    assert "Gast Ina" not in head.get("/admin/registrations").text


def test_admin_lists_show_the_university_address_inside_scope(app, db, chair, other_chair):
    mine = factories.make_member(db, "Ada Local", chair, username="ada", email="ada.local@tum.de")
    theirs = factories.make_member(db, "Bea Other", other_chair, username="bea", email="bea.other@tum.de")
    guest = factories.make_guest(db, mine, "Cleo Guest", username="cleo")
    head_id, _ = make_real_admin(username="head2")
    group_id, _ = make_real_admin(role="chair", chairs=[chair], username="group2")
    head, group = new_client(app), new_client(app)
    login_as(head, head_id)
    login_as(group, group_id)

    own = group.get("/admin/users").text
    assert "ada.local@tum.de" in own and "Ada Local" in own
    assert "bea.other@tum.de" not in own and "Bea Other" not in own
    detail = group.get(f"/admin/users/{mine.id}").text
    assert "ada.local@tum.de" in detail
    guest_page = group.get(f"/admin/users/{guest.id}").text
    assert "Guest account, no university e-mail" in guest_page
    found = group.get("/admin/users?q=ada.local@tum.de").text
    assert "Ada Local" in found and "Cleo Guest" not in found

    both = head.get("/admin/users").text
    assert "ada.local@tum.de" in both and "bea.other@tum.de" in both
    export = head.get("/admin/users/export.csv").content.decode("utf-8-sig")
    assert "ada.local@tum.de" in export and "bea.other@tum.de" in export
    scoped = group.get("/admin/users/export.csv").content.decode("utf-8-sig")
    assert "ada.local@tum.de" in scoped and "bea.other@tum.de" not in scoped
