"""Holes found in the December 2026 security review, one test each."""
import base64
import io
import os
import re
from io import StringIO
from unittest import mock

from django.contrib.auth import get_user_model
from django.core import mail
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import Client, SimpleTestCase, TestCase
from PIL import Image
from PIL.PngImagePlugin import PngInfo

from secureapp import keys
from secureapp.auth_utils import MAX_FAILURES
from secureapp.crypto import aead_encrypt
from secureapp.keyring import AAD_EMAIL
from secureapp.models import LoginAttempt, Post
from secureapp.photos import PhotoError, clean_photo
from secureapp.session_keys import COOKIE_NAME

from .test_auth import PASSWORD, make_account
from .test_confidentiality import full_account, sign_in
from .test_photos import jpeg_with_exif

Account = get_user_model()
SIGN_UP = {"name": "Nadia Rahman", "username": "nadia.rahman", "password1": PASSWORD,
           "password2": PASSWORD, "email": "nadia@example.com", "phone": "01700000000"}


def upload(image, kind, **options):
    out = io.BytesIO()
    image.save(out, kind, **options)
    return SimpleUploadedFile("photo", out.getvalue())


class RecoveryCodeTests(TestCase):
    def test_the_code_waiting_to_be_shown_is_not_readable_in_the_session(self):
        client = Client()
        client.post("/register/", SIGN_UP)
        stored = str(dict(client.session.items()))
        page = client.get("/register/recovery-code/")
        code = page.context["code"]
        self.assertRegex(code, r"^\w{5}-\w{5}-\w{5}-\w{5}$")
        self.assertContains(page, code)
        self.assertNotIn(code, stored)

    def test_the_code_is_shown_only_once(self):
        client = Client()
        client.post("/register/", SIGN_UP)
        client.get("/register/recovery-code/")
        self.assertRedirects(client.get("/register/recovery-code/"), "/login/")

    def test_the_page_with_the_code_is_not_kept_by_the_browser(self):
        client = Client()
        client.post("/register/", SIGN_UP)
        self.assertIn("no-store", client.get("/register/recovery-code/").get("Cache-Control", ""))

    def test_an_unknown_username_costs_the_same_scrypt_work(self):
        make_account()
        with mock.patch.object(keys, "derive_wrapping_key", wraps=keys.derive_wrapping_key) as derive:
            for username in ("alice", "ghost"):
                derive.reset_mock()
                Client().post("/recover/", {"username": username, "code": "AAAAA-BBBBB-CCCCC-DDDDD",
                                            "new1": "Second#Password2026", "new2": "Second#Password2026"})
                self.assertEqual(derive.call_count, 1, username)


class SessionTests(TestCase):
    def test_the_key_cookie_ends_with_the_browser(self):
        make_account()
        cookie = sign_in("alice").cookies[COOKIE_NAME]
        self.assertEqual((cookie["max-age"], cookie["expires"]), ("", ""))

    def test_decrypted_pages_are_not_kept_by_the_browser(self):
        full_account("alice")
        client = sign_in("alice")
        for url in ("/", "/messages/", "/account/"):
            self.assertIn("no-store", client.get(url).get("Cache-Control", ""), url)


class SignInTests(TestCase):
    def test_a_code_page_opened_before_the_lockout_is_locked_too(self):
        user, dek, _ = make_account()
        user.email_nonce, user.email_ct = aead_encrypt(dek, b"alice@example.com", AAD_EMAIL)
        user.two_step = True
        user.save()
        client = sign_in("alice")
        code = re.search(r"\d{6}", mail.outbox[-1].subject).group()
        for _ in range(MAX_FAILURES):
            LoginAttempt.objects.create(username="alice", successful=False)
        client.post("/login/verify/", {"code": code})
        self.assertNotIn("_auth_user_id", client.session)

    def test_the_admin_sign_in_has_the_same_lockout(self):
        Account.objects.create_superuser("root", password=PASSWORD)
        client = Client()
        for _ in range(MAX_FAILURES):
            client.post("/admin/login/", {"username": "root", "password": "nope"})
        client.post("/admin/login/", {"username": "root", "password": PASSWORD})
        self.assertNotIn("_auth_user_id", client.session)

    def test_the_admin_sign_in_still_works(self):
        Account.objects.create_superuser("root", password=PASSWORD)
        client = Client()
        client.post("/admin/login/", {"username": "root", "password": PASSWORD})
        self.assertIn("_auth_user_id", client.session)

    def test_a_visitor_cannot_choose_the_address_in_the_history(self):
        make_account()
        for sent, kept in (("1.2.3.4, 203.0.113.9", "203.0.113.9"), ("<b>x</b>", "127.0.0.1")):
            Client().post("/login/", {"username": "alice", "password": "nope"},
                          headers={"x-forwarded-for": sent})
            self.assertEqual(LoginAttempt.objects.latest("id").ip, kept)


class PasswordTests(TestCase):
    def test_a_password_made_from_the_username_is_refused(self):
        Client().post("/register/", {**SIGN_UP, "password1": "nadia.rahman1",
                                     "password2": "nadia.rahman1"})
        self.assertFalse(Account.objects.exists())

    def test_nobody_can_change_a_shared_demo_password(self):
        user, _, _ = full_account("maliha")
        sign_in("maliha").post("/account/password/", {
            "current": PASSWORD, "new1": "Second#Password2026", "new2": "Second#Password2026"})
        user.refresh_from_db()
        self.assertTrue(user.check_password(PASSWORD))


class PhotoMetadataTests(SimpleTestCase):
    def test_no_comment_xmp_or_exif_survives(self):
        image = Image.new("RGB", (40, 30), (200, 80, 40))
        exif = Image.Exif()
        exif[0x010F] = "SECRETPLACE"
        text = PngInfo()
        text.add_text("Comment", "SECRETPLACE")
        text.add_itxt("XML:com.adobe.xmp", "<x>SECRETPLACE</x>")
        for name, photo in {
            "jpeg comment": upload(image, "JPEG", comment=b"SECRETPLACE"),
            "jpeg xmp": upload(image, "JPEG", xmp=b"<x>SECRETPLACE</x>"),
            "jpeg exif": upload(image, "JPEG", exif=exif),
            "png exif": upload(image, "PNG", exif=exif),
            "png text": upload(image, "PNG", pnginfo=text),
            "png profile": upload(image, "PNG", icc_profile=b"SECRETPLACE"),
            "webp xmp": upload(image, "WEBP", xmp=b"<x>SECRETPLACE</x>"),
        }.items():
            with self.subTest(name):
                self.assertIn(b"SECRETPLACE", photo.read() if name != "png profile" else b"SECRETPLACE")
                photo.seek(0)
                cleaned = Image.open(io.BytesIO(clean_photo(photo)[0]))
                cleaned.load()
                self.assertNotIn("SECRETPLACE", str(cleaned.info))
                self.assertNotIn("icc_profile", cleaned.info)

    def test_a_see_through_png_stays_see_through(self):
        image = Image.new("P", (20, 20), 0)
        image.putpalette([255, 0, 0] + [0] * 765)
        cleaned = Image.open(io.BytesIO(clean_photo(upload(image, "PNG", transparency=0))[0]))
        self.assertEqual(cleaned.convert("RGBA").getpixel((5, 5))[3], 0)

    def test_a_small_file_that_unpacks_to_a_huge_picture_is_refused(self):
        for side in (10_000, 20_000):
            with self.subTest(side), self.assertRaises(PhotoError):
                clean_photo(upload(Image.new("1", (side, side)), "PNG"))


class StoredPhotoTypeTests(TestCase):
    def test_a_type_changed_in_the_database_is_never_sent(self):
        full_account("alice")
        client = sign_in("alice")
        client.post("/posts/new/", {"body": "x", "audience": "me", "photo": jpeg_with_exif()})
        Post.objects.update(image_type="text/html")
        response = client.get(f"/posts/{Post.objects.get().id}/photo/")
        self.assertNotIn("text/html", response["Content-Type"] if response.status_code == 200 else "")


class RotationTests(TestCase):
    def test_the_new_key_can_come_from_the_environment(self):
        kek = base64.b64encode(os.urandom(32)).decode()
        out = StringIO()
        with mock.patch.dict(os.environ, {"NEW_KEK_BASE64": kek}):
            call_command("rotate_kek", new_kek_id=2, stdout=out)
        self.assertIn("re-wrapped 0", out.getvalue())

    def test_no_key_at_all_is_refused(self):
        with self.assertRaisesMessage(CommandError, "NEW_KEK_BASE64"):
            call_command("rotate_kek", new_kek_id=2, stdout=StringIO())

    def test_the_new_key_needs_a_new_id(self):
        with self.assertRaisesMessage(CommandError, "id"):
            call_command("rotate_kek", new_kek_id=1, stdout=StringIO(),
                         new_kek_b64=base64.b64encode(os.urandom(32)).decode())
