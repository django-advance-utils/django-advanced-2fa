import datetime
import json
from time import time
from unittest import mock
from django.conf import settings
from django.core import mail
from django.utils import timezone
from django.contrib.auth import BACKEND_SESSION_KEY, SESSION_KEY, get_user_model
from django.contrib.auth.models import Group, Permission
from django.core.exceptions import ImproperlyConfigured
from django.shortcuts import resolve_url
from django.test import RequestFactory, TestCase, override_settings
from django.urls import reverse
from django.utils.http import urlencode

from django.http import HttpResponse

from django_modals.modals.modals import ModalException
from django_modals.processes import PROCESS_EDIT
from django_otp.plugins.otp_hotp.models import HOTPDevice
from django_otp.plugins.otp_static.models import StaticDevice
from django_otp.plugins.otp_totp.models import TOTPDevice

from modal_2fa.backends import CookieBackend
from modal_2fa.customise import CustomiseAuth
from modal_2fa.models import FailedLoginAttempt, RememberDeviceCookie, WebauthnCredential
from modal_2fa.users import ModalUserForm
from modal_2fa.utils import get_client_ip_address, get_cookie_backend_path, safe_redirect_url
from modal_2fa.wagtail_auth import Wagtail2FAMiddleware
from modal_2fa.webauthn import WebAuthnMixin

# Placeholder issuer; the guest-detection tests only compare idp against iss,
# so the tenant id here is a dummy and intentionally not a real tenant.
ISS = 'https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0'

test_user = {'username': 'test@test.com',
             'password': 'secret'}

invalid_user = {'username': 'test@test.com',
                'password': 'bad_password'}

# Fixed TOTP parameters matching UserMixin.create_TOTP_user: with t0 backdated
# ~3 steps, code '154567' verifies.
TEST_TOTP = dict(key='2a2bbba1092ffdd25a328ad1a0a5f5d61d7aacc4', step=30, digits=6, tolerance=0, drift=0)


class Mandatory2FACustomise(CustomiseAuth):
    # 2FA enforced for everyone -- referenced by override_settings as
    # 'examples.tests.Mandatory2FACustomise'.
    @staticmethod
    def user_2fa_optional(user):
        return False


class DiscoverablePasskeyCustomise(Mandatory2FACustomise):
    # Opts hardware keys into discoverable credentials -- referenced by
    # override_settings as 'examples.tests.DiscoverablePasskeyCustomise'.
    @staticmethod
    def passkey_resident_key(user):
        return 'preferred'


class NoPasskeysCustomise(Mandatory2FACustomise):
    # 'examples.tests.NoPasskeysCustomise'
    @staticmethod
    def allow_passkeys(user):
        return False


class OptionalNoPasskeysCustomise(CustomiseAuth):
    # 2FA optional and passkeys off -- 'examples.tests.OptionalNoPasskeysCustomise'.
    @staticmethod
    def allow_passkeys(user):
        return False


class NoTotpCustomise(Mandatory2FACustomise):
    # 'examples.tests.NoTotpCustomise'
    @staticmethod
    def allow_totp(user):
        return False


class NoFactorsCustomise(NoPasskeysCustomise):
    # 2FA mandatory but neither factor allowed -- 'examples.tests.NoFactorsCustomise'.
    @staticmethod
    def allow_totp(user):
        return False


class OptionalNoFactorsCustomise(CustomiseAuth):
    # 2FA optional, neither factor allowed -- 'examples.tests.OptionalNoFactorsCustomise'.
    @staticmethod
    def allow_passkeys(user):
        return False

    @staticmethod
    def allow_totp(user):
        return False


class UVRequiredCustomise(CustomiseAuth):
    # 'examples.tests.UVRequiredCustomise'
    @staticmethod
    def passkey_user_verification(user):
        return 'required'


class ExcludedIPCustomise(CustomiseAuth):
    # CIDR covering the test client's 127.0.0.1 -- referenced by override_settings
    # as 'examples.tests.ExcludedIPCustomise'.
    excluded_ips = ['127.0.0.0/8']


class TwoFactorOffCustomise(CustomiseAuth):
    # 2FA is out of scope for every request -- referenced by override_settings as
    # 'examples.tests.TwoFactorOffCustomise'. Stands in for a project that mounts the
    # auth views over only part of a site (one host, or one schema) while
    # authenticating users elsewhere through the same AUTHENTICATION_BACKENDS.
    @staticmethod
    def two_factor_enabled(request):
        return False


class SubclassedCookieBackend(CookieBackend):
    # A project scoping the backend to its own needs registers its own dotted path --
    # referenced by override_settings as 'examples.tests.SubclassedCookieBackend'.
    pass


class QuietCustomise(CustomiseAuth):
    # 'examples.tests.QuietCustomise'
    security_notifications = False


class SsoOnlyCustomise(CustomiseAuth):
    # Every user is Entra-only -- referenced by override_settings as
    # 'examples.tests.SsoOnlyCustomise'.
    @staticmethod
    def password_login_allowed(user):
        return False


class GroupAdminCustomise(CustomiseAuth):
    """Superuser-by-group semantics: is_superuser is ignored entirely.

    Stands in for a project whose membership lives outside the built-in
    permission system -- referenced by override_settings as
    'examples.tests.GroupAdminCustomise'.
    """

    @staticmethod
    def _in_admin_group(user, request=None):
        return request is not None and user.groups.filter(name='user-admins').exists()

    can_manage_users = can_manage_security = _in_admin_group


class WagtailCustomise(CustomiseAuth):
    # A project whose Wagtail admin is mounted at cms/ -- referenced by
    # override_settings as 'examples.tests.WagtailCustomise' and imported by
    # examples.wagtail_test_urls.
    wagtail_admin_prefix = 'cms/'


wagtail_middleware = settings.MIDDLEWARE + ['modal_2fa.wagtail_auth.Wagtail2FAMiddleware']


class UserMixin:
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.login_url = resolve_url(settings.LOGIN_URL)
        cls.User = get_user_model()

    def create_user(self, username=test_user['username'], password=test_user['password'], **kwargs):
        user = self.User.objects.create_user(username=username, email=username, password=password, **kwargs)
        return user

    def grant_user_admin(self, user):
        """Give ``user`` the change permission on the project's user model.

        Returns a re-fetched instance -- permission lookups are cached per
        instance, so the original would still report the old answer.
        """
        model = get_user_model()
        user.user_permissions.add(Permission.objects.get(
            content_type__app_label=model._meta.app_label,
            codename=f'change_{model._meta.model_name}'))
        return model.objects.get(pk=user.pk)

    def login_as(self, user, method='2fa'):
        """force_login plus the authentication_method marker a real login records --
        the factor-management modals step up any session without an accepted one."""
        self.client.force_login(user)
        session = self.client.session
        session['authentication_method'] = method
        session.save()

    def create_TOTP_user(self):
        user = self.create_user()
        user.totpdevice_set.create(
            key='2a2bbba1092ffdd25a328ad1a0a5f5d61d7aacc4', step=30,
            t0=int(time() - (30 * 3)), digits=6, tolerance=0, drift=0
        )
        return user


class LoginTest(UserMixin, TestCase):

    def test_not_logged_in(self):
        response = self.client.get(reverse('protected'))
        assert response.status_code == 302
        assert response.url == reverse('auth:login')[1:] + '?next=/Protected/'

    def checked_logged_in(self):
        response = self.client.get(reverse('protected'))
        assert response.status_code == 200

    def test_login(self):
        self.create_user()
        self.test_not_logged_in()
        response = self.client.post(reverse('auth:login'), test_user)
        assert response.status_code == 200
        self.checked_logged_in()

    def test_login_rejects_unsafe_next(self):
        # An off-site `next` must never drive the post-login redirect.
        self.create_user()
        response = self.client.post(reverse('auth:login') + '?next=https://evil.com/', test_user)
        assert response.status_code == 200
        for command in response.json():
            assert 'evil.com' not in command.get('url', '')
        self.checked_logged_in()

    def test_login_allows_safe_next(self):
        # A local `next` is honoured as before.
        self.create_user()
        response = self.client.post(reverse('auth:login') + '?next=/Protected/', test_user)
        assert response.status_code == 200
        assert {'function': 'redirect', 'url': '/Protected/'} in response.json()

    def test_2fa_cancel_without_part_login(self):
        # An already-authenticated user can reach the 2FA modal with no part_login;
        # cancelling must not 500 on a missing session key, and must keep their
        # session (only a mid-login cancel abandons the login).
        user = self.create_user()
        self.client.force_login(user)
        response = self.client.post(reverse('auth:auth_2fa'),
                                    data=json.dumps({'button': 'cancel'}),
                                    content_type='application/json',
                                    HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        assert response.status_code == 200
        assert {'function': 'close'} in response.json()
        assert '_auth_user_id' in self.client.session

    def test_TOPT_login(self):
        self.create_TOTP_user()
        self.test_not_logged_in()
        response = self.client.post(reverse('auth:login'), test_user)
        assert response.status_code == 200
        assert response.json() == [{'function': 'close'}, {'function': 'show_modal', 'modal': reverse('auth:auth_2fa')}]
        self.test_not_logged_in()
        response = self.client.post(reverse('auth:auth_2fa'), {'code': '154567'})
        assert response.status_code == 200
        assert self.client.session['authentication_method'] == '2fa'
        self.checked_logged_in()

    def test_username_block(self):
        user = self.create_user()
        self.test_not_logged_in()
        for i in range(1, 12):
            response = self.client.post(reverse('auth:login'), invalid_user)
            failed_attempt = FailedLoginAttempt.objects.get(id=user.id)
            assert failed_attempt.failed_attempts == i
            assert 'id_password' in response.json()[0]['html']
            assert response.status_code == 200
        self.test_not_logged_in()
        response = self.client.post(reverse('auth:login'), invalid_user)
        assert 'id_password' not in response.json()[0]['html']

    def test_locked_account_rejects_correct_password(self):
        # The lockout used to be UI-only: the form hid its fields, but a crafted
        # POST with the right password still authenticated.
        user = self.create_user()
        FailedLoginAttempt.objects.create(user=user, failed_attempts=11,
                                          locked_time=timezone.now() + datetime.timedelta(minutes=5))
        response = self.client.post(reverse('auth:login'), test_user)
        assert response.status_code == 200
        assert '_auth_user_id' not in self.client.session
        # ...and retrying while locked doesn't count as another attempt.
        assert FailedLoginAttempt.objects.get(user=user).failed_attempts == 11

    def test_username_lockout_expires(self):
        user = self.create_user()
        # Exceed the per-user threshold (default 10) so a timed lockout is applied.
        for _ in range(11):
            self.client.post(reverse('auth:login'), invalid_user)
        locked = FailedLoginAttempt.objects.get(user=user)
        assert locked.locked_time is not None
        # While the window is in effect the login form is replaced by the alert.
        response = self.client.post(reverse('auth:login'), invalid_user)
        assert 'id_password' not in response.json()[0]['html']
        # Simulate the lockout window elapsing.
        locked.locked_time = datetime.datetime.now() - datetime.timedelta(seconds=1)
        locked.save()
        response = self.client.post(reverse('auth:login'), invalid_user)
        # The form is back, and the expired lock has been cleared.
        assert 'id_password' in response.json()[0]['html']
        refreshed = FailedLoginAttempt.objects.get(user=user)
        assert refreshed.locked_time is None


@override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.ExcludedIPCustomise')
class ExcludedIPTest(UserMixin, TestCase):
    """Allowlisted IPs bypass the shared-IP lockout but not the per-user one."""

    nonexistent = {'username': 'ghost@nowhere.com', 'password': 'whatever'}

    def test_excluded_ip_not_locked(self):
        # Spray well past the IP threshold (default 20) with an unknown username,
        # so only the IP path could trigger.
        for _ in range(25):
            self.client.post(reverse('auth:login'), self.nonexistent)
        # No shared-IP row is ever recorded for an allowlisted address.
        assert not FailedLoginAttempt.objects.filter(user__isnull=True).exists()
        # And login is still served (not replaced by the 'IP Blocked' alert).
        response = self.client.post(reverse('auth:login'), self.nonexistent)
        assert 'id_password' in response.json()[0]['html']

    def test_excluded_ip_user_lockout_still_applies(self):
        user = self.create_user()
        # Wrong password for a real user, past the per-user threshold (default 10).
        for _ in range(11):
            self.client.post(reverse('auth:login'), invalid_user)
        # The account still locks -- per-user protection is unaffected by the
        # IP allowlist...
        assert FailedLoginAttempt.objects.get(user=user).locked_time is not None
        # ...while the shared IP is never recorded.
        assert not FailedLoginAttempt.objects.filter(user__isnull=True).exists()


class IpExcludedHelperTest(TestCase):
    """Unit coverage for CustomiseAuth.is_ip_excluded (CIDR + robustness)."""

    def test_cidr_and_exact_match(self):
        class C(CustomiseAuth):
            excluded_ips = ['10.0.0.0/24', '203.0.113.5']
        assert C.is_ip_excluded('10.0.0.7') is True      # inside CIDR
        assert C.is_ip_excluded('203.0.113.5') is True   # exact host
        assert C.is_ip_excluded('10.0.1.7') is False     # outside CIDR

    def test_empty_default(self):
        assert CustomiseAuth.is_ip_excluded('127.0.0.1') is False

    def test_malformed_inputs_are_safe(self):
        class C(CustomiseAuth):
            excluded_ips = ['not-an-ip', '10.0.0.0/24']
        assert C.is_ip_excluded(None) is False
        assert C.is_ip_excluded('garbage') is False
        # The malformed entry is skipped; the valid one still matches.
        assert C.is_ip_excluded('10.0.0.5') is True


class TwoFactorThrottleTest(UserMixin, TestCase):
    """The 2FA step is rate-limited just like the password step, so a stolen
    password can't buy unlimited TOTP guesses."""

    valid_code = '154567'   # valid for the fixed device key/time in create_TOTP_user
    wrong_code = '000000'

    def _start_2fa(self):
        # Correct password for a TOTP user advances to the 2FA modal (part_login).
        response = self.client.post(reverse('auth:login'), test_user)
        assert response.json() == [{'function': 'close'},
                                   {'function': 'show_modal', 'modal': reverse('auth:auth_2fa')}]

    def test_wrong_code_accumulates_and_locks(self):
        user = self.create_TOTP_user()
        self._start_2fa()
        # Each wrong code is recorded against the user (default threshold 10).
        for i in range(1, 12):
            response = self.client.post(reverse('auth:auth_2fa'), {'code': self.wrong_code})
            assert FailedLoginAttempt.objects.get(user=user).failed_attempts == i
            assert 'id_code' in response.json()[0]['html']
        # Threshold exceeded: the lock is applied and the code field is withdrawn.
        assert FailedLoginAttempt.objects.get(user=user).locked_time is not None
        response = self.client.post(reverse('auth:auth_2fa'), {'code': self.wrong_code})
        assert 'id_code' not in response.json()[0]['html']

    def test_locked_rejects_correct_code(self):
        self.create_TOTP_user()
        self._start_2fa()
        for _ in range(11):
            self.client.post(reverse('auth:auth_2fa'), {'code': self.wrong_code})
        # Even the correct code must not log in while the lockout window is active.
        self.client.post(reverse('auth:auth_2fa'), {'code': self.valid_code})
        assert '_auth_user_id' not in self.client.session
        assert 'authentication_method' not in self.client.session

    def test_locked_attempt_does_not_extend_lockout(self):
        user = self.create_TOTP_user()
        self._start_2fa()
        for _ in range(11):
            self.client.post(reverse('auth:auth_2fa'), {'code': self.wrong_code})
        attempts = FailedLoginAttempt.objects.get(user=user).failed_attempts
        # Retrying while locked must not keep incrementing the counter.
        self.client.post(reverse('auth:auth_2fa'), {'code': self.wrong_code})
        assert FailedLoginAttempt.objects.get(user=user).failed_attempts == attempts

    def test_success_clears_attempts(self):
        user = self.create_TOTP_user()
        self._start_2fa()
        # Prior failures recorded against this user (set directly to avoid the
        # per-device django-otp throttle that would block an immediate retry).
        FailedLoginAttempt.objects.create(user=user, failed_attempts=3)
        response = self.client.post(reverse('auth:auth_2fa'), {'code': self.valid_code})
        assert self.client.session['authentication_method'] == '2fa'
        assert not FailedLoginAttempt.objects.filter(user=user).exists()

    def test_ip_lock_does_not_block_2fa(self):
        # A shared-IP lockout (caused by an unrelated attacker spraying logins)
        # must not block a legitimate user who has already reached the 2FA step:
        # the 2FA throttle is user-scoped, not IP-scoped.
        self.create_TOTP_user()
        self._start_2fa()   # part_login established while the IP is still clean
        FailedLoginAttempt.objects.create(
            ip_address='127.0.0.1', failed_attempts=99,
            locked_time=datetime.datetime.now() + datetime.timedelta(seconds=30),
        )
        # The user's own 2FA is unaffected -- the code field is still presented
        # (an IP block would have replaced it with the lockout alert).
        response = self.client.post(reverse('auth:auth_2fa'), {'code': self.wrong_code})
        assert 'id_code' in response.json()[0]['html']

    def test_wrong_code_does_not_touch_ip_counter(self):
        # Wrong 2FA codes are recorded against the user only, never the shared IP.
        self.create_TOTP_user()
        self._start_2fa()
        self.client.post(reverse('auth:auth_2fa'), {'code': self.wrong_code})
        assert not FailedLoginAttempt.objects.filter(user__isnull=True).exists()

    def test_password_failures_carry_into_2fa(self):
        user = self.create_TOTP_user()
        # Two bad passwords build up a counter.
        for _ in range(2):
            self.client.post(reverse('auth:login'), invalid_user)
        assert FailedLoginAttempt.objects.get(user=user).failed_attempts == 2
        # Reaching 2FA with the correct password must NOT reset that counter,
        # otherwise the 2FA throttle would start fresh on every login.
        self._start_2fa()
        assert FailedLoginAttempt.objects.get(user=user).failed_attempts == 2


class MicrosoftGuestTest(TestCase):
    """Guest detection / admission policy on CustomiseAuth (no DB or HTTP needed)."""

    def test_member_by_acct_allowed(self):
        claims = {'iss': ISS, 'acct': 0}
        assert CustomiseAuth.microsoft_is_guest(claims) is False
        assert CustomiseAuth.microsoft_allowed(claims) is True

    def test_guest_by_acct_blocked(self):
        claims = {'iss': ISS, 'acct': 1}
        assert CustomiseAuth.microsoft_is_guest(claims) is True
        assert CustomiseAuth.microsoft_allowed(claims) is False

    def test_guest_by_idp_mismatch_without_acct(self):
        # No acct claim configured, but the home idp differs from the issuer.
        claims = {'iss': ISS, 'idp': 'https://sts.windows.net/other-tenant/'}
        assert CustomiseAuth.microsoft_is_guest(claims) is True
        assert CustomiseAuth.microsoft_allowed(claims) is False

    def test_member_without_acct_or_idp(self):
        # Native member: no acct, no idp emitted.
        claims = {'iss': ISS}
        assert CustomiseAuth.microsoft_is_guest(claims) is False
        assert CustomiseAuth.microsoft_allowed(claims) is True

    def test_idp_equal_to_iss_is_member(self):
        claims = {'iss': ISS, 'idp': ISS}
        assert CustomiseAuth.microsoft_is_guest(claims) is False

    def test_allow_guests_admits_guest(self):
        class AllowGuests(CustomiseAuth):
            microsoft_allow_guests = True

        claims = {'iss': ISS, 'acct': 1}
        assert AllowGuests.microsoft_is_guest(claims) is True
        assert AllowGuests.microsoft_allowed(claims) is True


class SafeRedirectTest(TestCase):
    """safe_redirect_url accepts only local targets (no DB or HTTP needed)."""

    def setUp(self):
        self.request = RequestFactory().get('/auth/login/')

    def test_relative_path_allowed(self):
        assert safe_redirect_url(self.request, '/Protected/') == '/Protected/'

    def test_absolute_external_blocked(self):
        assert safe_redirect_url(self.request, 'https://evil.com/') is None

    def test_scheme_relative_blocked(self):
        assert safe_redirect_url(self.request, '//evil.com') is None

    def test_javascript_blocked(self):
        assert safe_redirect_url(self.request, 'javascript:alert(1)') is None

    def test_unsafe_returns_fallback(self):
        assert safe_redirect_url(self.request, 'https://evil.com/', fallback='/') == '/'

    def test_missing_returns_fallback(self):
        assert safe_redirect_url(self.request, None, fallback='/') == '/'


class WebAuthnSignCountTest(UserMixin, TestCase):
    """The stored counter is forwarded so clone/rollback detection is active."""

    def _harness(self, request):
        # Build the mixin without its settings-driven __init__; we only exercise
        # check_authentication, which needs request/rp_id/last_error.
        harness = WebAuthnMixin.__new__(WebAuthnMixin)
        harness.last_error = None
        harness.rp_id = 'localhost'
        harness.request = request
        return harness

    def _request(self, credential_id):
        request = RequestFactory().post('/auth/2FA/', {'data': json.dumps({'id': credential_id})})
        request.session = {'auth_challenge': '00'}
        return request

    def test_stored_sign_count_is_verified(self):
        user = self.create_user()
        WebauthnCredential.objects.create(
            user=user, rp_id='localhost', credential_public_key='AAAA',
            credential_id='abc123', sign_count=5,
        )
        harness = self._harness(self._request('abc123'))
        verified = mock.Mock(new_sign_count=6)
        with mock.patch('modal_2fa.webauthn.verify_authentication_response', return_value=verified) as verify, \
                mock.patch('modal_2fa.webauthn.base64url_to_bytes', return_value=b''):
            assert harness.check_authentication(user) is True
        # The last seen counter (5), not a hardcoded 0, is what gets verified.
        assert verify.call_args.kwargs['credential_current_sign_count'] == 5
        # And the new counter is persisted for next time.
        assert WebauthnCredential.objects.get(credential_id='abc123').sign_count == 6

    def test_unknown_credential_fails_cleanly(self):
        user = self.create_user()
        # An asserted id with no matching credential must fail, not raise.
        harness = self._harness(self._request('does-not-exist'))
        with mock.patch('modal_2fa.webauthn.verify_authentication_response') as verify:
            assert harness.check_authentication(user) is False
        verify.assert_not_called()


@override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.Mandatory2FACustomise')
class TwoFactorSetupChoiceTest(UserMixin, TestCase):
    """A user with no second factor gets the setup choice screen, not an instant QR."""

    def _part_login(self):
        user = self.create_user()
        response = self.client.post(reverse('auth:login'), test_user)
        assert {'function': 'show_modal', 'modal': reverse('auth:auth_2fa')} in response.json()
        return user

    def _button(self, name):
        return self.client.post(reverse('auth:auth_2fa'), data=json.dumps({'button': name}),
                                content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')

    def test_choice_screen_and_no_junk_device(self):
        self._part_login()
        response = self.client.get(reverse('auth:auth_2fa'))
        content = response.content.decode()
        assert 'setup_passkey' in content
        assert 'setup_totp' in content
        assert 'id_code' not in content
        # The old flow wrote an unconfirmed TOTPDevice on every GET.
        assert TOTPDevice.objects.count() == 0

    def test_totp_path_completes_login(self):
        user = self._part_login()
        response = self._button('setup_totp')
        assert 'id_code' in response.content.decode()
        device = TOTPDevice.objects.get(user=user, confirmed=False)
        for field, value in TEST_TOTP.items():
            setattr(device, field, value)
        device.t0 = int(time() - (30 * 3))
        device.save()
        response = self.client.post(reverse('auth:auth_2fa'), {'code': '154567'})
        assert response.status_code == 200
        assert self.client.session['authentication_method'] == '2fa'
        assert '_auth_user_id' in self.client.session
        assert TOTPDevice.objects.get(user=user).confirmed

    def test_back_returns_to_choice(self):
        user = self._part_login()
        self._button('setup_totp')
        assert TOTPDevice.objects.filter(user=user).exists()
        response = self._button('setup_back')
        assert not TOTPDevice.objects.filter(user=user).exists()
        assert 'setup_passkey' in response.content.decode()

    def test_cancel_during_totp_setup_does_not_brick_next_login(self):
        # Cancel used to leave the unconfirmed secret behind, and a stray row
        # made every later choice-screen POST resolve to totp_new -- so both
        # setup buttons became no-ops and the user could never log in.
        user = self._part_login()
        self._button('setup_totp')
        self._button('cancel')
        assert '_auth_user_id' not in self.client.session
        assert not TOTPDevice.objects.filter(user=user).exists()
        self.client.post(reverse('auth:login'), test_user)
        response = self._button('setup_passkey')
        assert response.json()[0]['function'] == 'register_authentication'
        response = self._button('setup_totp')
        assert 'id_code' in response.content.decode()

    def test_stray_unconfirmed_row_does_not_change_mode(self):
        # Belt and braces: even if an unconfirmed row survives (another tab,
        # a crash), the choice screen's buttons still work.
        user = self._part_login()
        TOTPDevice.objects.create(user=user, confirmed=False)
        response = self._button('setup_passkey')
        assert response.json()[0]['function'] == 'register_authentication'

    def test_bare_post_cannot_bypass_choice(self):
        # The code field is deleted in choice mode; a crafted POST must not
        # reach form_valid and log in with no second factor.
        self._part_login()
        response = self.client.post(reverse('auth:auth_2fa'), {})
        assert response.status_code == 200
        assert '_auth_user_id' not in self.client.session
        self.client.post(reverse('auth:auth_2fa'), {'code': '123456'})
        assert '_auth_user_id' not in self.client.session


class PasskeyOnlyLoginTest(UserMixin, TestCase):
    """A passkey alone is a second factor: no TOTP required, and password alone no longer suffices."""

    def _passkey_user(self):
        user = self.create_user()
        credential = WebauthnCredential.objects.create(
            user=user, rp_id='localhost', credential_public_key='AAAA',
            credential_id='abc123', sign_count=5, transports='internal,hybrid')
        return user, credential

    def test_password_alone_does_not_log_in(self):
        # Even with 2FA optional (the default customise), a passkey counts as a
        # second factor so the backend must part-login, not log in.
        self._passkey_user()
        response = self.client.post(reverse('auth:login'), test_user)
        assert {'function': 'show_modal', 'modal': reverse('auth:auth_2fa')} in response.json()
        assert self.client.session.get('part_login') == test_user['username']
        assert '_auth_user_id' not in self.client.session

    def test_2fa_modal_is_passkey_only(self):
        self._passkey_user()
        self.client.post(reverse('auth:login'), test_user)
        response = self.client.get(reverse('auth:auth_2fa'))
        content = response.content.decode()
        assert '"authenticate"' in content            # prompt auto-fires on load
        assert 'use_passkey' in content               # manual retry button
        assert 'id_code' not in content               # no TOTP field
        assert 'setup_totp' not in content            # and no enrolment offer mid-login
        assert 'internal' in content                  # stored transports echoed to the browser

    def test_passkey_completes_login(self):
        self._passkey_user()
        self.client.post(reverse('auth:login'), test_user)
        self.client.get(reverse('auth:auth_2fa'))     # generates auth_challenge
        verified = mock.Mock(new_sign_count=6)
        with mock.patch('modal_2fa.webauthn.verify_authentication_response', return_value=verified), \
                mock.patch('modal_2fa.webauthn.base64url_to_bytes', return_value=b''):
            response = self.client.post(reverse('auth:auth_2fa'),
                                        {'ajax_method': 'auth', 'data': json.dumps({'id': 'abc123'})},
                                        HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        assert response.status_code == 200
        assert self.client.session['authentication_method'] == '2fa'
        assert '_auth_user_id' in self.client.session
        assert 'part_login' not in self.client.session
        # A double-submit / replay finds the challenge already consumed: a clean
        # error, not a 500 -- and not a failed attempt toward the lockout.
        with mock.patch('modal_2fa.webauthn.verify_authentication_response', return_value=verified), \
                mock.patch('modal_2fa.webauthn.base64url_to_bytes', return_value=b''):
            response = self.client.post(reverse('auth:auth_2fa'),
                                        {'ajax_method': 'auth', 'data': json.dumps({'id': 'abc123'})},
                                        HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        assert response.status_code == 200
        assert 'expired' in response.content.decode()
        assert not FailedLoginAttempt.objects.filter(failed_attempts__gt=0).exists()

    def test_malformed_assertion_fails_cleanly(self):
        self._passkey_user()
        self.client.post(reverse('auth:login'), test_user)
        self.client.get(reverse('auth:auth_2fa'))
        for data in ({}, {'data': 'not json'}, {'data': json.dumps({'no_id': 1})}, {'data': '[]'}):
            with self.subTest(data=data):
                response = self.client.post(reverse('auth:auth_2fa'), {'ajax_method': 'auth', **data},
                                            HTTP_X_REQUESTED_WITH='XMLHttpRequest')
                assert response.status_code == 200
                assert 'Could not sign in with passkey' in response.content.decode()
        assert '_auth_user_id' not in self.client.session

    def test_use_passkey_button_returns_fresh_challenge(self):
        self._passkey_user()
        self.client.post(reverse('auth:login'), test_user)
        response = self.client.post(reverse('auth:auth_2fa'), data=json.dumps({'button': 'use_passkey'}),
                                    content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        assert response.json()[0]['function'] == 'authenticate'

    def test_cancelled_dialog_is_not_an_error(self):
        self._passkey_user()
        self.client.post(reverse('auth:login'), test_user)
        response = self.client.post(reverse('auth:auth_2fa'), {'ajax_method': 'cancelled'},
                                    HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        assert response.status_code == 200
        assert response.json() == []
        assert FailedLoginAttempt.objects.count() == 0

    def test_passkey_only_user_can_add_totp(self):
        # The cross-platform escape hatch: a signed-in passkey-only user adds an
        # authenticator app via auth:change_2fa.
        user, _ = self._passkey_user()
        self.login_as(user)
        response = self.client.get(reverse('auth:change_2fa'))
        assert 'id_code' in response.content.decode()
        device = TOTPDevice.objects.get(user=user, confirmed=False)
        for field, value in TEST_TOTP.items():
            setattr(device, field, value)
        device.t0 = int(time() - (30 * 3))
        device.save()
        self.client.post(reverse('auth:change_2fa'), {'code': '154567'})
        assert TOTPDevice.objects.filter(user=user, confirmed=True).exists()


@override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.Mandatory2FACustomise')
class PasskeyRegistrationTest(UserMixin, TestCase):

    registration_response = {'authenticatorAttachment': 'platform', 'response': {'transports': ['internal', 'hybrid']}}

    def _part_login(self):
        user = self.create_user()
        self.client.post(reverse('auth:login'), test_user)
        return user

    def test_registration_options(self):
        self._part_login()
        response = self.client.post(reverse('auth:auth_2fa'), data=json.dumps({'button': 'setup_passkey'}),
                                    content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        command = response.json()[0]
        assert command['function'] == 'register_authentication'
        creation = json.loads(command['creation'])
        # 'discouraged' for both keeps hardware keys (YubiKeys) touch-only --
        # anything stronger makes browsers demand/force a PIN on the key, and
        # the password already covers the knowledge factor.
        assert creation['authenticatorSelection']['residentKey'] == 'discouraged'
        assert creation['authenticatorSelection']['userVerification'] == 'discouraged'

    @override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.DiscoverablePasskeyCustomise')
    def test_resident_key_hook(self):
        self._part_login()
        response = self.client.post(reverse('auth:auth_2fa'), data=json.dumps({'button': 'setup_passkey'}),
                                    content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        creation = json.loads(response.json()[0]['creation'])
        assert creation['authenticatorSelection']['residentKey'] == 'preferred'

    def test_register_completes_login(self):
        user = self._part_login()
        self.client.post(reverse('auth:auth_2fa'), data=json.dumps({'button': 'setup_passkey'}),
                         content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        verified = mock.Mock(credential_public_key=b'pub', credential_id=b'cid', sign_count=0)
        with mock.patch('modal_2fa.webauthn.verify_registration_response', return_value=verified):
            response = self.client.post(reverse('auth:auth_2fa'),
                                        {'ajax_method': 'register',
                                         'data': json.dumps(self.registration_response)},
                                        HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        assert response.status_code == 200
        credential = WebauthnCredential.objects.get(user=user)
        assert credential.name == 'This device'
        assert credential.transports == 'internal,hybrid'
        assert self.client.session['authentication_method'] == '2fa'
        assert '_auth_user_id' in self.client.session
        assert 'part_login' not in self.client.session

    def test_existing_credential_excluded_with_transports(self):
        user = self.create_user()
        WebauthnCredential.objects.create(user=user, rp_id='localhost', credential_public_key='AAAA',
                                          credential_id='abc123', sign_count=0, transports='internal')
        self.login_as(user)
        response = self.client.post(reverse('auth:user_devices'), data=json.dumps({'button': 'add_webauthn'}),
                                    content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        creation = json.loads(response.json()[0]['creation'])
        assert creation['excludeCredentials'][0]['transports'] == ['internal']

    def test_devices_modal_registration_offers_naming(self):
        user = self.create_user()
        self.client.force_login(user)
        self.client.post(reverse('auth:user_devices'), data=json.dumps({'button': 'add_webauthn'}),
                         content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        verified = mock.Mock(credential_public_key=b'pub', credential_id=b'cid', sign_count=0)
        with mock.patch('modal_2fa.webauthn.verify_registration_response', return_value=verified):
            response = self.client.post(reverse('auth:user_devices'),
                                        {'ajax_method': 'register',
                                         'data': json.dumps({'response': {'transports': ['usb']}})},
                                        HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        credential = WebauthnCredential.objects.get(user=user)
        assert credential.name == 'Security key'
        content = response.content.decode()
        assert 'Name passkey' in content              # naming modal, not a silent close
        assert {'function': 'close'} not in response.json()
        # A first factor counts as 2FA, so the naming modal isn't stepped up.
        assert self.client.session['authentication_method'] == '2fa'
        assert self.client.get(reverse('auth:name_passkey', args=[f'pk-{credential.pk}'])).status_code == 200

    def test_rename_own_passkey_only(self):
        user = self.create_user()
        credential = WebauthnCredential.objects.create(user=user, rp_id='localhost', credential_public_key='AAAA',
                                                       credential_id='abc123', sign_count=0, name='This device')
        self.login_as(user)
        self.client.post(reverse('auth:name_passkey', args=[f'pk-{credential.pk}']), {'name': 'Work laptop'})
        credential.refresh_from_db()
        assert credential.name == 'Work laptop'
        other = self.create_user(username='other@test.com')
        self.client.force_login(other)
        with self.assertRaises(ModalException):
            self.client.get(reverse('auth:name_passkey', args=[f'pk-{credential.pk}']))


class PasswordOnlySessionTest(UserMixin, TestCase):

    def test_password_only_login_marks_session(self):
        self.create_user()
        self.client.post(reverse('auth:login'), test_user)
        assert '_auth_user_id' in self.client.session
        # Recorded for display/menus; no gate (admin, Wagtail) accepts 'password'.
        assert self.client.session['authentication_method'] == 'password'


class UserDevicesSecurityTest(UserMixin, TestCase):

    def _other_users_rows(self):
        other = self.create_user(username='other@test.com')
        credential = WebauthnCredential.objects.create(user=other, rp_id='localhost', credential_public_key='AAAA',
                                                       credential_id='abc123', sign_count=0)
        cookie = RememberDeviceCookie.objects.create(user=other, active=True, name='other laptop')
        return credential, cookie

    def test_anonymous_redirected_to_login(self):
        for url_name in ('auth:user_devices', 'auth:change_2fa', 'auth:remove_2fa', 'auth:confirm_remember'):
            with self.subTest(url=url_name):
                response = self.client.get(reverse(url_name))
                assert response.status_code == 302
                assert response.url == reverse('auth:login')

    def test_cannot_remove_another_users_rows(self):
        credential, cookie = self._other_users_rows()
        self.client.force_login(self.create_user())
        for button in ('remove_webauthn', 'confirm_remove_webauthn'):
            self.client.post(reverse('auth:user_devices'),
                             data=json.dumps({'button': button, 'id': credential.id}),
                             content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        for url_name in ('auth:user_devices', 'auth:confirm_remember'):
            self.client.post(reverse(url_name),
                             data=json.dumps({'button': 'remove_device', 'id': cookie.id}),
                             content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        assert WebauthnCredential.objects.filter(id=credential.id).exists()
        assert RememberDeviceCookie.objects.filter(id=cookie.id).exists()

    def test_remove_own_passkey_confirms_then_refreshes(self):
        user = self.create_user()
        credential = WebauthnCredential.objects.create(user=user, rp_id='localhost', credential_public_key='AAAA',
                                                       credential_id='abc123', sign_count=0, name='Old key')
        self.login_as(user)
        response = self.client.post(reverse('auth:user_devices'),
                                    data=json.dumps({'button': 'remove_webauthn', 'id': credential.id}),
                                    content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        assert 'Remove passkey' in response.content.decode()
        assert WebauthnCredential.objects.filter(id=credential.id).exists()
        response = self.client.post(reverse('auth:user_devices'),
                                    data=json.dumps({'button': 'confirm_remove_webauthn', 'id': credential.id}),
                                    content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        assert not WebauthnCredential.objects.filter(id=credential.id).exists()
        assert {'function': 'reload'} not in response.json()


class Remove2FAAllFactorsTest(UserMixin, TestCase):

    def test_confirm_removes_every_factor(self):
        user = self.create_TOTP_user()
        WebauthnCredential.objects.create(user=user, rp_id='localhost', credential_public_key='AAAA',
                                          credential_id='abc123', sign_count=0)
        RememberDeviceCookie.objects.create(user=user, active=True, name='laptop')
        self.login_as(user)
        content = self.client.get(reverse('auth:remove_2fa')).content.decode()
        assert '1 passkey' in content
        assert '1 trusted device' in content
        self.client.post(reverse('auth:remove_2fa'), data=json.dumps({'button': 'confirm'}),
                         content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        assert not user.totpdevice_set.exists()
        assert not user.webauthn.exists()
        assert not RememberDeviceCookie.objects.filter(user=user).exists()


class Change2FAGuardTest(UserMixin, TestCase):

    def test_post_without_pending_device_fails_cleanly(self):
        # The unconfirmed row can vanish (another tab): the code must fail as
        # 'Incorrect Code', not 500 on device=None.
        self.login_as(self.create_TOTP_user())
        response = self.client.post(reverse('auth:change_2fa'), {'code': '000000'})
        assert response.status_code == 200
        assert 'Incorrect Code' in response.content.decode()


class FactorManagementStepUpTest(UserMixin, TestCase):
    """A session that never proved the user's existing factor can't manage factors."""

    gated = ('auth:user_devices', 'auth:change_2fa', 'auth:remove_2fa', 'auth:confirm_remember')

    def test_cookie_session_is_stepped_up(self):
        self.login_as(self.create_TOTP_user(), method='cookie')
        for url_name in self.gated:
            with self.subTest(url=url_name):
                response = self.client.get(reverse(url_name))
                assert response.status_code == 302
                assert response.url == reverse('auth:auth_2fa') + '?' + urlencode({'next': reverse(url_name)})
                response = self.client.get(reverse(url_name), HTTP_X_REQUESTED_WITH='XMLHttpRequest')
                assert response.json() == [{'function': 'show_modal', 'modal': reverse('auth:auth_2fa')}]

    def test_cookie_session_cannot_enrol_new_totp(self):
        # The bypass: enrolling a fresh secret would set '2fa' and delete the
        # factor this session never proved.
        user = self.create_TOTP_user()
        self.login_as(user, method='cookie')
        self.client.post(reverse('auth:change_2fa'), {'code': '154567'})
        assert TOTPDevice.objects.filter(user=user).count() == 1
        assert self.client.session['authentication_method'] == 'cookie'

    def test_unmarked_session_of_passkey_user_is_stepped_up(self):
        # e.g. a password-only session from before the user had a passkey.
        user = self.create_user()
        WebauthnCredential.objects.create(user=user, rp_id='localhost', credential_public_key='AAAA',
                                          credential_id='abc123', sign_count=0)
        self.client.force_login(user)
        assert self.client.get(reverse('auth:remove_2fa')).status_code == 302
        self.client.post(reverse('auth:remove_2fa'), data=json.dumps({'button': 'confirm'}),
                         content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        assert user.webauthn.exists()

    def test_accepted_methods_pass(self):
        for method in ('2fa', 'microsoft'):
            with self.subTest(method=method):
                self.login_as(self.create_TOTP_user(), method=method)
                assert self.client.get(reverse('auth:change_2fa')).status_code == 200
                self.User.objects.all().delete()

    def test_user_without_a_factor_can_enrol(self):
        self.login_as(self.create_user(), method='password')
        assert self.client.get(reverse('auth:change_2fa')).status_code == 200
        assert self.client.get(reverse('auth:user_devices')).status_code == 200

    def test_step_up_then_manage(self):
        user = self.create_TOTP_user()
        self.login_as(user, method='cookie')
        self.client.post(reverse('auth:auth_2fa'), {'code': '154567'})
        assert self.client.session['authentication_method'] == '2fa'
        assert self.client.get(reverse('auth:change_2fa')).status_code == 200


class FactorPolicyTest(UserMixin, TestCase):
    """allow_passkeys / allow_totp / passkey_user_verification are enforced on the server."""

    verified_registration = mock.Mock(credential_public_key=b'pub', credential_id=b'cid', sign_count=0)

    def _passkey_user(self):
        user = self.create_user()
        WebauthnCredential.objects.create(user=user, rp_id='localhost', credential_public_key='AAAA',
                                          credential_id='abc123', sign_count=0)
        return user

    def _ajax(self, url_name, data):
        return self.client.post(reverse(url_name), data=json.dumps(data),
                                content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')

    def _register(self, url_name, **post):
        with mock.patch('modal_2fa.webauthn.verify_registration_response',
                        return_value=self.verified_registration) as verify:
            response = self.client.post(reverse(url_name), {'ajax_method': 'register', **post},
                                        HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        return response, verify

    def _assert_passkey(self):
        with mock.patch('modal_2fa.webauthn.verify_authentication_response',
                        return_value=mock.Mock(new_sign_count=1)) as verify, \
                mock.patch('modal_2fa.webauthn.base64url_to_bytes', return_value=b''):
            self.client.post(reverse('auth:auth_2fa'), {'ajax_method': 'auth', 'data': json.dumps({'id': 'abc123'})},
                             HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        return verify

    @override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.NoPasskeysCustomise')
    def test_disallowed_user_cannot_register_from_devices(self):
        user = self.create_user()
        self.login_as(user, method='password')
        assert self._ajax('auth:user_devices', {'button': 'add_webauthn'}).json() == []
        self._register('auth:user_devices', data=json.dumps({'response': {}}))
        assert not user.webauthn.exists()

    @override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.NoPasskeysCustomise')
    def test_disallowed_passkey_does_not_sign_in(self):
        self._passkey_user()
        self.client.post(reverse('auth:login'), test_user)
        content = self.client.get(reverse('auth:auth_2fa')).content.decode()
        assert '"authenticate"' not in content         # no prompt for the disallowed passkey
        assert 'id_code' in content                    # authenticator-app setup instead
        verify = self._assert_passkey()
        verify.assert_not_called()
        assert '_auth_user_id' not in self.client.session

    @override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.OptionalNoPasskeysCustomise')
    def test_disallowed_passkey_is_not_a_factor(self):
        self._passkey_user()
        self.client.post(reverse('auth:login'), test_user)
        assert self.client.session['authentication_method'] == 'password'

    @override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.NoFactorsCustomise')
    def test_neither_factor_allowed_offers_nothing(self):
        user = self.create_user()
        self.client.post(reverse('auth:login'), test_user)
        content = self.client.get(reverse('auth:auth_2fa')).content.decode()
        assert 'No two-factor method is available' in content
        for offer in ('setup_passkey', 'setup_totp', 'id_code'):
            assert offer not in content
        assert not TOTPDevice.objects.filter(user=user).exists()

    @override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.NoTotpCustomise')
    def test_change_2fa_refused_when_totp_disallowed(self):
        self.login_as(self.create_user(), method='password')
        assert self.client.get(reverse('auth:change_2fa')).status_code == 403
        assert not TOTPDevice.objects.exists()

    @override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.UVRequiredCustomise')
    def test_required_user_verification_enforced_by_server(self):
        user = self._passkey_user()
        self.client.post(reverse('auth:login'), test_user)
        self.client.get(reverse('auth:auth_2fa'))
        assert self._assert_passkey().call_args.kwargs['require_user_verification'] is True
        self.login_as(user)
        self._ajax('auth:user_devices', {'button': 'add_webauthn'})
        _, verify = self._register('auth:user_devices', data=json.dumps({'response': {}}))
        assert verify.call_args.kwargs['require_user_verification'] is True

    def test_user_verification_not_required_by_default(self):
        self._passkey_user()
        self.client.post(reverse('auth:login'), test_user)
        self.client.get(reverse('auth:auth_2fa'))
        assert self._assert_passkey().call_args.kwargs['require_user_verification'] is False

    def test_registration_sanitises_client_fields(self):
        user = self.create_user()
        self.login_as(user, method='password')
        self._ajax('auth:user_devices', {'button': 'add_webauthn'})
        response, _ = self._register('auth:user_devices', name='x' * 100,
                                     data=json.dumps({'response': {'transports': None}}))
        assert response.status_code == 200
        credential = user.webauthn.get()
        assert credential.name == 'x' * 60
        assert credential.transports == ''

    @override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.NoTotpCustomise')
    def test_change_2fa_refusal_is_a_command_over_ajax(self):
        self.login_as(self.create_user(), method='password')
        response = self.client.get(reverse('auth:change_2fa'), HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        assert response.json()[0]['function'] == 'message'

    @override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.OptionalNoFactorsCustomise')
    def test_menu_hides_setup_when_no_method_allowed(self):
        self.login_as(self.create_user(), method='password')
        assert reverse('auth:auth_2fa') not in self.client.get(reverse('basic')).content.decode()

    def test_menu_offers_setup_by_default(self):
        self.login_as(self.create_user(), method='password')
        assert reverse('auth:auth_2fa') in self.client.get(reverse('basic')).content.decode()


class CodeDeviceTest(UserMixin, TestCase):
    """Any confirmed django-otp device that checks a typed code is a second factor, and its code is taken."""

    def _backup_code_user(self):
        user = self.create_user()
        device = StaticDevice.objects.create(user=user, name='backup', confirmed=True)
        device.token_set.create(token='backup1')
        return user

    def test_backup_codes_alone_are_asked_for(self):
        user = self._backup_code_user()
        self.client.post(reverse('auth:login'), test_user)
        assert SESSION_KEY not in self.client.session          # the password alone is not enough
        content = self.client.get(reverse('auth:auth_2fa')).content.decode()
        assert 'id_code' in content
        assert '<svg' not in content                           # and no enrolment is offered
        self.client.post(reverse('auth:auth_2fa'), {'code': 'wrong'})
        assert SESSION_KEY not in self.client.session
        StaticDevice.objects.update(throttling_failure_timestamp=None, throttling_failure_count=0)
        self.client.post(reverse('auth:auth_2fa'), {'code': 'backup1'})
        assert self.client.session[SESSION_KEY] == str(user.pk)
        assert self.client.session['authentication_method'] == '2fa'
        assert not StaticDevice.objects.get().token_set.exists()   # used up

    def test_hotp_code_is_taken(self):
        from django_otp.oath import hotp
        user = self.create_user()
        device = HOTPDevice.objects.create(user=user, confirmed=True)
        self.client.post(reverse('auth:login'), test_user)
        assert SESSION_KEY not in self.client.session
        self.client.post(reverse('auth:auth_2fa'), {'code': str(hotp(device.bin_key, device.counter)).zfill(6)})
        assert self.client.session['authentication_method'] == '2fa'

    def test_remove_2fa_removes_backup_codes(self):
        user = self._backup_code_user()
        self.login_as(user)
        assert '1 other code device' in self.client.get(reverse('auth:remove_2fa')).content.decode()
        self.client.post(reverse('auth:remove_2fa'), data=json.dumps({'button': 'confirm'}), **XHR)
        assert not StaticDevice.objects.exists()


class PaddedUsernameLockoutTest(UserMixin, TestCase):
    """The form strips and normalises the username, so the lockout must look the user up the same way."""

    # Padded either side, and full-width letters that normalise to the plain ones.
    variants = (' test@test.com', 'test@test.com ', '\uff54est@test.com')

    def test_locked_user_is_refused_however_the_name_is_typed(self):
        user = self.create_user()
        FailedLoginAttempt.objects.create(user=user, failed_attempts=11,
                                          locked_time=timezone.now() + datetime.timedelta(minutes=5))
        for username in self.variants:
            with self.subTest(username=username):
                self.client.post(reverse('auth:login'), {**test_user, 'username': username})
                assert SESSION_KEY not in self.client.session

    def test_failures_count_against_the_user(self):
        user = self.create_user()
        for username in self.variants:
            self.client.post(reverse('auth:login'), {'username': username, 'password': 'wrong'})
        assert FailedLoginAttempt.objects.get(user=user).failed_attempts == len(self.variants)

    def test_clearing_without_a_user_leaves_other_addresses(self):
        FailedLoginAttempt.objects.create(ip_address='203.0.113.5', failed_attempts=3)
        FailedLoginAttempt.clear_failed_attempts(RequestFactory().get('/'), None)
        assert FailedLoginAttempt.objects.filter(ip_address='203.0.113.5').exists()


class PasskeyNamingUrlTest(UserMixin, TestCase):

    def test_passkey_is_added_when_the_naming_url_is_not_mounted(self):
        from django.urls import NoReverseMatch
        user = self.create_user()
        self.login_as(user, method='password')
        verified = mock.Mock(credential_public_key=b'pub', credential_id=b'cid', sign_count=0)
        with mock.patch('modal_2fa.webauthn.verify_registration_response', return_value=verified), \
                mock.patch('modal_2fa.webauthn.WebAuthnMixin.get_challenge', return_value=b''), \
                mock.patch('modal_2fa.auth.ajax_modal_replace', side_effect=NoReverseMatch):
            response = self.client.post(reverse('auth:user_devices'), {
                'ajax_method': 'register', 'data': json.dumps({'response': {}})}, HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        assert response.status_code == 200
        assert user.webauthn.count() == 1
        assert self.client.session[SESSION_KEY] == str(user.pk)      # still signed in


class UnusableFactorTest(UserMixin, TestCase):
    """A user whose only second factor is a passkey made for another host is refused here, not offered a new one."""

    def test_refused_without_enrolment(self):
        user = self.create_user()
        WebauthnCredential.objects.create(user=user, rp_id='elsewhere.example', credential_id='eA', sign_count=0)
        self.client.post(reverse('auth:login'), test_user)
        content = self.client.get(reverse('auth:auth_2fa')).content.decode()
        assert 'cannot be used here' in content
        for offer in ('setup_passkey', 'setup_totp', 'use_passkey', 'id_code', '<svg'):
            assert offer not in content
        for button in ('setup_passkey', 'setup_totp'):
            self.client.post(reverse('auth:auth_2fa'), data=json.dumps({'button': button}), **XHR)
        self.client.post(reverse('auth:auth_2fa'), {'code': '123456'})
        self.client.post(reverse('auth:auth_2fa'), {})
        assert SESSION_KEY not in self.client.session
        assert not TOTPDevice.objects.exists()


class SessionRotationTest(UserMixin, TestCase):
    """Upgrading a session to '2fa' rotates its key, as a login does."""

    def test_first_passkey_from_devices_rotates_key(self):
        user = self.create_user()
        self.login_as(user, method='password')
        before = self.client.session.session_key
        self.client.post(reverse('auth:user_devices'), data=json.dumps({'button': 'add_webauthn'}),
                         content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        verified = mock.Mock(credential_public_key=b'pub', credential_id=b'cid', sign_count=0)
        with mock.patch('modal_2fa.webauthn.verify_registration_response', return_value=verified):
            self.client.post(reverse('auth:user_devices'),
                             {'ajax_method': 'register', 'data': json.dumps({'response': {}})},
                             HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        assert self.client.session['authentication_method'] == '2fa'
        assert self.client.session.session_key != before

    def test_change_2fa_enrolment_rotates_key(self):
        user = self.create_user()
        self.login_as(user, method='password')
        self.client.get(reverse('auth:change_2fa'))
        device = TOTPDevice.objects.get(user=user, confirmed=False)
        for field, value in TEST_TOTP.items():
            setattr(device, field, value)
        device.t0 = int(time() - (30 * 3))
        device.save()
        before = self.client.session.session_key
        self.client.post(reverse('auth:change_2fa'), {'code': '154567'})
        assert self.client.session['authentication_method'] == '2fa'
        assert self.client.session.session_key != before

    def test_passkey_step_up_rotates_key(self):
        # auth_login() neither flushes nor cycles when the same user is already
        # in the session, so a cookie session stepped up by passkey kept its id.
        user = self.create_user()
        WebauthnCredential.objects.create(user=user, rp_id='localhost', credential_public_key='AAAA',
                                          credential_id='abc123', sign_count=5)
        self.login_as(user, method='cookie')
        self.client.get(reverse('auth:auth_2fa'))
        before = self.client.session.session_key
        with mock.patch('modal_2fa.webauthn.verify_authentication_response',
                        return_value=mock.Mock(new_sign_count=6)), \
                mock.patch('modal_2fa.webauthn.base64url_to_bytes', return_value=b''):
            self.client.post(reverse('auth:auth_2fa'), {'ajax_method': 'auth', 'data': json.dumps({'id': 'abc123'})},
                             HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        assert self.client.session['authentication_method'] == '2fa'
        assert self.client.session.session_key != before

    def test_totp_step_up_rotates_key(self):
        self.login_as(self.create_TOTP_user(), method='cookie')
        before = self.client.session.session_key
        self.client.post(reverse('auth:auth_2fa'), {'code': '154567'})
        assert self.client.session['authentication_method'] == '2fa'
        assert self.client.session.session_key != before

    def test_first_passkey_from_setup_screen_rotates_key(self):
        # A signed-in 'password' session using 'Set up 2FA' -> register().
        self.login_as(self.create_user(), method='password')
        self.client.post(reverse('auth:auth_2fa'), data=json.dumps({'button': 'setup_passkey'}),
                         content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        before = self.client.session.session_key
        verified = mock.Mock(credential_public_key=b'pub', credential_id=b'cid', sign_count=0)
        with mock.patch('modal_2fa.webauthn.verify_registration_response', return_value=verified):
            self.client.post(reverse('auth:auth_2fa'),
                             {'ajax_method': 'register', 'data': json.dumps({'response': {}})},
                             HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        assert self.client.session['authentication_method'] == '2fa'
        assert self.client.session.session_key != before


class StepUpCancelTest(UserMixin, TestCase):

    def test_cancel_on_full_page_step_up_leaves_the_page(self):
        self.login_as(self.create_TOTP_user(), method='cookie')
        response = self.client.post(reverse('auth:auth_2fa'),
                                    {'button': 'cancel', 'modal_type': 'no-parent'},
                                    HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        assert {'function': 'redirect', 'url': settings.LOGIN_REDIRECT_URL} in response.json()
        assert '_auth_user_id' in self.client.session


class PasswordLoginAllowedHookTest(UserMixin, TestCase):
    """The password_login_allowed policy hook (default + the demo's group rule)."""

    def test_default_allows_password(self):
        user = self.create_user()
        assert CustomiseAuth.password_login_allowed(user) is True

    def test_example_blocks_sso_only_group(self):
        from django.contrib.auth.models import Group
        from examples.customise import ExampleCustomise
        user = self.create_user()
        # Not in the group -> normal password login.
        assert ExampleCustomise.password_login_allowed(user) is True
        user.groups.add(Group.objects.create(name='sso-only'))
        # In the 'sso-only' group -> Entra-only, password refused.
        assert ExampleCustomise.password_login_allowed(user) is False


@override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.SsoOnlyCustomise')
class SsoOnlyLoginTest(UserMixin, TestCase):
    """An Entra-only user (password_login_allowed -> False) cannot log in with a
    password. Enforcement is at the backend, so the Microsoft path -- which never
    checks a password -- is unaffected."""

    def test_backend_refuses_correct_password(self):
        self.create_user()
        request = RequestFactory().post(self.login_url)
        # Correct credentials, but policy blocks the password path entirely.
        user = CookieBackend().authenticate(
            request, username=test_user['username'], password=test_user['password'])
        assert user is None

    def test_http_login_blocked(self):
        self.create_user()
        response = self.client.post(reverse('auth:login'), test_user)
        assert response.status_code == 200
        # Correct password, but the user is never authenticated.
        assert '_auth_user_id' not in self.client.session


class TwoFactorEnabledHookTest(UserMixin, TestCase):
    """The two_factor_enabled scope hook: default on, and no request to scope against."""

    def test_default_is_enabled(self):
        assert CustomiseAuth.two_factor_enabled(RequestFactory().post('/')) is True

    def test_no_request_still_answers(self):
        # authenticate() can be called without a request; there is nothing to scope
        # against, so the default applies rather than blowing up.
        assert CustomiseAuth.two_factor_enabled(None) is True

    def test_totp_user_is_held_at_2fa_when_enabled(self):
        # The contrast for the disabled case below: same user, hook left at its default.
        self.create_TOTP_user()
        response = self.client.post(reverse('auth:login'), test_user)
        assert response.status_code == 200
        assert '_auth_user_id' not in self.client.session


@override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.TwoFactorOffCustomise')
class TwoFactorDisabledTest(UserMixin, TestCase):
    """With two_factor_enabled -> False, CookieBackend is a plain ModelBackend.

    A user who *has* a TOTP device is the interesting case: without the hook the
    backend parks a part_login and returns None, so a login outside the 2FA area
    fails unless ModelBackend is left behind CookieBackend to catch it.
    """

    def request_with_session(self):
        # A real session (rather than a bare RequestFactory request) so that the
        # unhooked behaviour runs to completion and each test below fails on its own
        # assertion rather than on a missing-attribute error part way through.
        request = RequestFactory().post(self.login_url)
        request.session = {}
        return request

    def authenticate(self, request, user=test_user):
        return CookieBackend().authenticate(
            request, username=user['username'], password=user['password'])

    def test_backend_returns_a_totp_user_directly(self):
        self.create_TOTP_user()
        user = self.authenticate(self.request_with_session())
        assert user is not None
        assert user.get_username() == test_user['username']

    def test_no_part_login_is_parked(self):
        # A parked part_login would be left behind for auth views that are not routed
        # into this area to consume.
        self.create_TOTP_user()
        request = self.request_with_session()
        self.authenticate(request)
        assert CookieBackend.part_login_key not in request.session

    def test_no_authentication_method_is_recorded(self):
        # Nothing here cleared the second factor, so nothing should claim it did.
        self.create_TOTP_user()
        request = self.request_with_session()
        self.authenticate(request)
        assert 'authentication_method' not in request.session

    def test_trusted_device_table_is_not_read(self):
        # The point for a multi-tenant project: a request from outside the 2FA area
        # must not touch modal_2fa's tables at all.
        self.create_TOTP_user()
        with mock.patch.object(RememberDeviceCookie, 'test_cookie', return_value=False) as test_cookie:
            self.authenticate(self.request_with_session())
        test_cookie.assert_not_called()

    def test_http_login_completes_without_a_2fa_step(self):
        self.create_TOTP_user()
        response = self.client.post(reverse('auth:login'), test_user)
        assert response.status_code == 200
        assert '_auth_user_id' in self.client.session

    def test_wrong_password_is_still_refused(self):
        # Scoping 2FA out must not scope out authentication.
        self.create_TOTP_user()
        assert self.authenticate(self.request_with_session(), invalid_user) is None


class ModalTitleTest(UserMixin, TestCase):
    """Every auth modal should render a title rather than an empty header."""

    def test_remove_2fa_modal_has_a_title(self):
        from modal_2fa.auth import Modal2FARemove
        assert Modal2FARemove.modal_title == 'Remove 2FA'

    def test_remove_2fa_modal_renders_its_title(self):
        user = self.create_TOTP_user()
        self.login_as(user)
        response = self.client.get(reverse('auth:remove_2fa'))
        assert response.status_code == 200
        assert 'Remove 2FA' in response.content.decode()


class CookieBackendPathTest(TestCase):
    """The dotted path recorded on the session when we complete a login ourselves."""

    def test_default_single_backend(self):
        with override_settings(AUTHENTICATION_BACKENDS=['modal_2fa.auth.CookieBackend']):
            assert get_cookie_backend_path() == 'modal_2fa.auth.CookieBackend'

    def test_subclass_path_is_used(self):
        with override_settings(AUTHENTICATION_BACKENDS=['examples.tests.SubclassedCookieBackend']):
            assert get_cookie_backend_path() == 'examples.tests.SubclassedCookieBackend'

    def test_cookie_backend_found_behind_another_backend(self):
        # Not simply the first entry: the CookieBackend one is what matters.
        with override_settings(AUTHENTICATION_BACKENDS=[
                'django.contrib.auth.backends.ModelBackend',
                'examples.tests.SubclassedCookieBackend']):
            assert get_cookie_backend_path() == 'examples.tests.SubclassedCookieBackend'

    def test_falls_back_when_no_cookie_backend_registered(self):
        with override_settings(AUTHENTICATION_BACKENDS=['django.contrib.auth.backends.ModelBackend']):
            assert get_cookie_backend_path() == 'modal_2fa.auth.CookieBackend'

    def test_unimportable_entry_is_skipped(self):
        with override_settings(AUTHENTICATION_BACKENDS=[
                'no.such.module.Backend', 'examples.tests.SubclassedCookieBackend']):
            assert get_cookie_backend_path() == 'examples.tests.SubclassedCookieBackend'


@override_settings(AUTHENTICATION_BACKENDS=['examples.tests.SubclassedCookieBackend'])
class SubclassedBackendLoginTest(UserMixin, TestCase):
    """A project that subclasses CookieBackend must stay logged in after 2FA.

    django.contrib.auth.get_user() only restores a session whose recorded backend
    path is listed in AUTHENTICATION_BACKENDS. Recording our own path when the
    project registered a subclass means the session is discarded on the very next
    request and the user is silently signed out again.
    """

    def test_2fa_login_survives_the_next_request(self):
        self.create_TOTP_user()
        response = self.client.post(reverse('auth:login'), test_user)
        assert response.status_code == 200
        response = self.client.post(reverse('auth:auth_2fa'), {'code': '154567'})
        assert response.status_code == 200
        assert self.client.session['authentication_method'] == '2fa'
        # The session records the registered path, so it is honoured rather than dropped.
        assert self.client.session[BACKEND_SESSION_KEY] == 'examples.tests.SubclassedCookieBackend'
        # And the proof that matters: a protected page, on a fresh request.
        assert self.client.get(reverse('protected')).status_code == 200

    @override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.Mandatory2FACustomise')
    def test_passkey_setup_login_survives_the_next_request(self):
        # The setup choice screen's passkey path completes the login too.
        self.create_user()
        self.client.post(reverse('auth:login'), test_user)
        self.client.post(reverse('auth:auth_2fa'), data=json.dumps({'button': 'setup_passkey'}),
                         content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        verified = mock.Mock(credential_public_key=b'pub', credential_id=b'cid', sign_count=0)
        with mock.patch('modal_2fa.webauthn.verify_registration_response', return_value=verified):
            self.client.post(reverse('auth:auth_2fa'),
                             {'ajax_method': 'register', 'data': json.dumps({'response': {}})},
                             HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        assert self.client.session['authentication_method'] == '2fa'
        assert self.client.session[BACKEND_SESSION_KEY] == 'examples.tests.SubclassedCookieBackend'
        assert self.client.get(reverse('protected')).status_code == 200


class ClientIpTest(TestCase):
    """X-Forwarded-For is only trusted behind a configured reverse proxy."""

    def _request(self, **extra):
        return RequestFactory().get('/', REMOTE_ADDR='10.0.0.1', **extra)

    @override_settings(BEHIND_REVERSE_PROXY=False)
    def test_xff_ignored_without_proxy(self):
        # No proxy: a spoofed header must not override the real peer address.
        request = self._request(HTTP_X_FORWARDED_FOR='1.2.3.4')
        assert get_client_ip_address(request) == '10.0.0.1'

    @override_settings(BEHIND_REVERSE_PROXY=True)
    def test_rightmost_xff_used_behind_proxy(self):
        # Behind a proxy: the right-most (proxy-observed) entry wins; the
        # client-spoofable left-most entry is ignored.
        request = self._request(HTTP_X_FORWARDED_FOR='1.2.3.4, 9.9.9.9')
        assert get_client_ip_address(request) == '9.9.9.9'

    @override_settings(BEHIND_REVERSE_PROXY=True)
    def test_remote_addr_used_when_no_xff(self):
        assert get_client_ip_address(self._request()) == '10.0.0.1'

    @override_settings(AUTHENTICATION_TRUSTED_PROXY_COUNT=1)
    def test_one_proxy_ignores_spoofed_left_entry(self):
        request = self._request(HTTP_X_FORWARDED_FOR='9.9.9.9, 1.2.3.4')
        assert get_client_ip_address(request) == '1.2.3.4'

    @override_settings(AUTHENTICATION_TRUSTED_PROXY_COUNT=2)
    def test_two_proxies_pick_client(self):
        # CDN -> Traefik: client is the 2nd entry from the right.
        request = self._request(HTTP_X_FORWARDED_FOR='1.1.1.1, 2.2.2.2')
        assert get_client_ip_address(request) == '1.1.1.1'

    @override_settings(AUTHENTICATION_TRUSTED_PROXY_COUNT=2)
    def test_two_proxies_spoof_safe(self):
        # A forged entry can only be prepended; xff[-2] stays anchored to the client.
        request = self._request(HTTP_X_FORWARDED_FOR='evil, 1.1.1.1, 2.2.2.2')
        assert get_client_ip_address(request) == '1.1.1.1'

    @override_settings(AUTHENTICATION_TRUSTED_PROXY_COUNT=2)
    def test_short_header_falls_back_to_remote_addr(self):
        # Fewer hops than configured (proxy bypassed/misconfigured): don't trust it.
        request = self._request(HTTP_X_FORWARDED_FOR='1.2.3.4')
        assert get_client_ip_address(request) == '10.0.0.1'

    @override_settings(BEHIND_REVERSE_PROXY=True, AUTHENTICATION_TRUSTED_PROXY_COUNT=2)
    def test_explicit_count_overrides_legacy_flag(self):
        request = self._request(HTTP_X_FORWARDED_FOR='1.1.1.1, 2.2.2.2, 3.3.3.3')
        # count=2 -> xff[-2]; the legacy boolean (which would give xff[-1]) is ignored.
        assert get_client_ip_address(request) == '2.2.2.2'


class AccessHookDefaultsTest(UserMixin, TestCase):
    """The defaults for can_manage_users / can_manage_security preserve the
    behaviour of the hardcoded checks they replaced."""

    def test_permission_string_is_derived_from_the_user_model(self):
        # The point of the hook: the permission tracks AUTH_USER_MODEL instead of
        # naming auth.User, which does not exist once the model is swapped out.
        user = self.create_user()
        model = get_user_model()
        with mock.patch.object(type(user), 'has_perm', return_value=True) as has_perm:
            assert CustomiseAuth.can_manage_users(user) is True
        has_perm.assert_called_once_with(f'{model._meta.app_label}.change_{model._meta.model_name}')

    def test_can_manage_users_follows_the_real_permission(self):
        user = self.create_user()
        assert CustomiseAuth.can_manage_users(user) is False
        assert CustomiseAuth.can_manage_users(self.grant_user_admin(user)) is True

    def test_can_manage_security_defaults_to_is_superuser(self):
        user = self.create_user()
        assert CustomiseAuth.can_manage_security(user) is False
        user.is_superuser = True
        assert CustomiseAuth.can_manage_security(user) is True

    def test_class_level_permission_resolution(self):
        # django-modals resolves permission on the class (not an instance) when a
        # caller asks whether to render an edit button; it passes None as self, so
        # ModalUserForm.permission must cope with having no request.
        user = self.create_user()
        assert ModalUserForm.user_has_perm(ModalUserForm, user, PROCESS_EDIT) is False
        assert ModalUserForm.user_has_perm(ModalUserForm, self.grant_user_admin(user), PROCESS_EDIT) is True


@override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.GroupAdminCustomise')
class GroupAdminAccessTest(UserMixin, TestCase):
    """A customisation that decides access by group membership alone overrides
    both the permission check and is_superuser."""

    def signed_in(self, in_group, **kwargs):
        user = self.create_user(**kwargs)
        if in_group:
            user.groups.add(Group.objects.get_or_create(name='user-admins')[0])
        self.client.force_login(user)
        return user

    def test_group_member_reaches_both_modals(self):
        self.signed_in(True)
        assert self.client.get(reverse('auth:user_admin_modal')).status_code == 200
        assert self.client.get(reverse('auth:security_admin_modal')).status_code == 200

    def test_superuser_outside_the_group_is_denied(self):
        # is_superuser is deliberately ignored by this customisation.
        self.signed_in(False, is_superuser=True, is_staff=True)
        with self.assertRaises(ModalException):
            self.client.get(reverse('auth:user_admin_modal'))
        with self.assertRaises(ModalException):
            self.client.get(reverse('auth:security_admin_modal'))

    def test_group_member_reaches_user_and_invite_modals(self):
        user = self.signed_in(True)
        assert self.client.get(reverse('auth:user', args=[f'pk-{user.pk}'])).status_code == 200
        assert self.client.get(reverse('auth:invite_user_confirm', args=[f'pk-{user.pk}'])).status_code == 200


class UserTableAccessTest(UserMixin, TestCase):
    """UserTable lists every user and is routed at /user-table/ in the demo, so
    it needs the same gate as the modal that embeds it."""

    url = '/user-table/'

    def get(self):
        # django_datatables' detect_device reads HTTP_USER_AGENT unguarded, so a
        # request that gets past the gate needs one.
        return self.client.get(self.url, HTTP_USER_AGENT='test')

    def test_anonymous_is_sent_to_login(self):
        response = self.get()
        assert response.status_code == 302
        assert response.url.startswith(self.login_url)

    def test_signed_in_without_permission_is_forbidden(self):
        self.client.force_login(self.create_user())
        assert self.get().status_code == 403

    def test_permitted_user_gets_the_table(self):
        self.client.force_login(self.grant_user_admin(self.create_user()))
        assert self.get().status_code == 200


class AuthMenuVisibilityTest(UserMixin, TestCase):
    """add_auth_menu offers the admin entries according to the hooks."""

    def menu_html(self, user):
        self.client.force_login(user)
        return self.client.get(reverse('basic')).content.decode()

    def test_plain_user_sees_neither_entry(self):
        html = self.menu_html(self.create_user())
        assert reverse('auth:user_admin_modal') not in html
        assert reverse('auth:security_admin_modal') not in html

    def test_permission_reveals_user_admin_only(self):
        html = self.menu_html(self.grant_user_admin(self.create_user()))
        assert reverse('auth:user_admin_modal') in html
        assert reverse('auth:security_admin_modal') not in html

    def test_superuser_sees_both(self):
        html = self.menu_html(self.create_user(is_superuser=True, is_staff=True))
        assert reverse('auth:user_admin_modal') in html
        assert reverse('auth:security_admin_modal') in html

    @override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.GroupAdminCustomise')
    def test_group_membership_reveals_both(self):
        user = self.create_user()
        user.groups.add(Group.objects.create(name='user-admins'))
        html = self.menu_html(user)
        assert reverse('auth:user_admin_modal') in html
        assert reverse('auth:security_admin_modal') in html

    def _passkey_only_user(self):
        user = self.create_user()
        WebauthnCredential.objects.create(user=user, rp_id='localhost', credential_public_key='AAAA',
                                          credential_id='abc123', sign_count=0)
        return user

    def test_passkey_user_sees_management_entries(self):
        html = self.menu_html(self._passkey_only_user())
        assert reverse('auth:user_devices') in html
        assert reverse('auth:remove_2fa') in html
        assert reverse('auth:auth_2fa') not in html

    @override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.NoPasskeysCustomise')
    def test_disallowed_passkey_is_not_a_factor_in_the_menu(self):
        # Same predicate as AuthGateMixin: a session that isn't stepped up for
        # this user must not be offered the entries the step-up protects.
        html = self.menu_html(self._passkey_only_user())
        assert reverse('auth:user_devices') not in html
        assert reverse('auth:remove_2fa') not in html
        assert reverse('auth:auth_2fa') in html


class RememberCookieFlagsTest(UserMixin, TestCase):
    """The trusted-device (2FA-bypass) cookie carries hardened flags."""

    def test_set_cookie_security_flags(self):
        user = self.create_user()
        cookie = RememberDeviceCookie.objects.create(user=user, key='abc', active=True)
        response = HttpResponse()
        cookie.set_cookie(response)
        morsel = response.cookies[RememberDeviceCookie.cookie_name(user)]
        assert morsel['secure']
        assert morsel['httponly']
        assert morsel['samesite'] == 'Lax'


class ShortTrustCustomise(CustomiseAuth):
    # Referenced by override_settings as 'examples.tests.ShortTrustCustomise'.
    @staticmethod
    def remember_days(user, request=None):
        return 1


class HostRpIdCustomise(CustomiseAuth):
    # Referenced by override_settings as 'examples.tests.HostRpIdCustomise': the rp id is the request's host.
    @staticmethod
    def webauthn_rp_id(request):
        return request.get_host().split(':')[0] if request else 'fallback.example'


class RememberDaysTest(UserMixin, TestCase):
    """A trusted device skips 2FA for remember_days from when it was trusted, checked on the server."""

    def _request(self, cookie):
        request = RequestFactory().get('/')
        request.COOKIES[RememberDeviceCookie.cookie_name(cookie.user)] = f'{cookie.key}:{cookie.id}'
        return request

    def _cookie(self, age_days):
        user = self.create_user()
        cookie = RememberDeviceCookie.objects.create(user=user, key='abc', active=True)
        RememberDeviceCookie.objects.filter(id=cookie.id).update(
            created=cookie.created - datetime.timedelta(days=age_days))
        cookie.refresh_from_db()
        return cookie

    def test_default_is_a_year(self):
        cookie = self._cookie(age_days=364)
        assert RememberDeviceCookie.test_cookie(self._request(cookie), cookie.user, active=True)
        cookie = RememberDeviceCookie.objects.get(id=cookie.id)
        RememberDeviceCookie.objects.filter(id=cookie.id).update(
            created=cookie.created - datetime.timedelta(days=2))
        assert not RememberDeviceCookie.test_cookie(self._request(cookie), cookie.user, active=True)

    @override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.ShortTrustCustomise')
    def test_a_cookie_older_than_remember_days_is_refused(self):
        """The browser may keep the cookie; the server still stops trusting it on time."""
        fresh = self._cookie(age_days=0)
        assert RememberDeviceCookie.test_cookie(self._request(fresh), fresh.user, active=True)
        RememberDeviceCookie.objects.filter(id=fresh.id).update(
            created=fresh.created - datetime.timedelta(days=1, minutes=1))
        assert not RememberDeviceCookie.test_cookie(self._request(fresh), fresh.user, active=True)

    @override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.ShortTrustCustomise')
    def test_cookie_expires_remember_days_after_it_was_trusted(self):
        """Rotating the key on each use must not stretch the trust: the expiry follows ``created``."""
        cookie = self._cookie(age_days=0)
        response = HttpResponse()
        cookie.set_cookie(response)
        max_age = int(response.cookies[RememberDeviceCookie.cookie_name(cookie.user)]['max-age'])
        from django.utils import timezone
        expected = (cookie.created + datetime.timedelta(days=1) - timezone.now()).total_seconds()
        assert abs(max_age - expected) <= 2

    @override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.ShortTrustCustomise')
    def test_rotating_the_key_does_not_stretch_the_trust(self):
        cookie = self._cookie(age_days=0)
        RememberDeviceCookie.objects.filter(id=cookie.id).update(
            created=cookie.created - datetime.timedelta(hours=23))
        cookie.refresh_from_db()
        response = HttpResponse()
        RememberDeviceCookie.update_cookie(cookie.user, self._request(cookie), response)
        max_age = int(response.cookies[RememberDeviceCookie.cookie_name(cookie.user)]['max-age'])
        assert 3600 - 5 <= max_age <= 3600 + 2  # the hour left of the day, neither a fresh day nor nothing


@override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.HostRpIdCustomise', WEBAUTHN_RP_NAME='',
                   ALLOWED_HOSTS=['.example.com'])
class PerRequestRpIdTest(UserMixin, TestCase):
    """The rp id comes from CustomiseAuth.webauthn_rp_id, per request."""

    def _view(self, host):
        view = WebAuthnMixin()
        view.request = RequestFactory().get('/', HTTP_HOST=host)
        return view

    def test_rp_id_follows_the_request(self):
        assert self._view('one.example.com').rp_id == 'one.example.com'
        assert self._view('two.example.com:8000').rp_id == 'two.example.com'

    def test_rp_name_falls_back_to_the_rp_id(self):
        assert self._view('one.example.com').rp_name == 'one.example.com'

    def test_only_this_hosts_passkeys_are_offered(self):
        from modal_2fa.webauthn import get_user_authenticators

        user = self.create_user()
        for rp_id in ('one.example.com', 'two.example.com'):
            WebauthnCredential.objects.create(user=user, rp_id=rp_id, credential_id=rp_id, sign_count=0)
        request = RequestFactory().get('/', HTTP_HOST='one.example.com')
        assert [c.rp_id for c in get_user_authenticators(user, request)] == ['one.example.com']

    def test_rp_id_read_before_the_request_is_not_kept(self):
        view = WebAuthnMixin()
        assert view.rp_id == 'fallback.example'
        view.request = RequestFactory().get('/', HTTP_HOST='one.example.com')
        assert view.rp_id == 'one.example.com'

    def test_an_assigned_rp_id_wins(self):
        view = self._view('one.example.com')
        view.rp_id = 'fixed.example'
        assert view.rp_id == 'fixed.example'


class PasskeyOnlyUserTest(UserMixin, TestCase):
    """A passkey is a second factor: a user whose only one is a passkey must not get in on a password."""

    def _authenticate(self):
        request = RequestFactory().post('/auth/login/')
        request.session = {}
        return CookieBackend().authenticate(request, **test_user), request

    def test_passkey_only_user_is_sent_to_the_second_factor(self):
        user = self.create_user()
        WebauthnCredential.objects.create(user=user, rp_id='localhost', credential_id='x', sign_count=0)
        authenticated, request = self._authenticate()
        assert authenticated is None
        assert CookieBackend.get_part_login(request) == user.username

    def test_a_passkey_for_another_host_still_counts(self):
        """Where the rp id varies by host, a password on the host without the passkey must not be enough."""
        user = self.create_user()
        WebauthnCredential.objects.create(user=user, rp_id='elsewhere.example', credential_id='x', sign_count=0)
        authenticated, request = self._authenticate()
        assert authenticated is None
        assert CookieBackend.get_part_login(request) == user.username

    def test_the_2fa_step_does_not_enrol_an_authenticator_app_for_a_passkey_user(self):
        """With only the password, scanning a fresh QR code at the 2FA step must not get a passkey user in."""
        from django_otp.oath import TOTP
        from django_otp.plugins.otp_totp.models import TOTPDevice

        user = self.create_user()
        WebauthnCredential.objects.create(user=user, rp_id='localhost', credential_id='eA', sign_count=0)
        self.client.post(reverse('auth:login'), test_user)
        page = self.client.get(reverse('auth:auth_2fa'))
        assert b'<svg' not in page.content          # no QR code to scan
        assert not TOTPDevice.objects.filter(user=user).exists()
        # Even a device made behind the form's back, and its correct code, gets nowhere.
        device = TOTPDevice.objects.create(user=user, confirmed=False)
        token = TOTP(device.bin_key, device.step, device.t0, device.digits, device.drift).token()
        self.client.post(reverse('auth:auth_2fa'), {'code': str(token).zfill(6)})
        assert BACKEND_SESSION_KEY not in self.client.session
        assert not TOTPDevice.objects.filter(user=user, confirmed=True).exists()


class LandingCustomise(CustomiseAuth):
    # Referenced by override_settings as 'examples.tests.LandingCustomise'.
    @staticmethod
    def login_redirect_url(request):
        return '/landing/'


class LoginRedirectUrlTest(TestCase):
    """A full-page sign-in with no ?next= lands where CustomiseAuth.login_redirect_url says."""

    def _response(self):
        from modal_2fa.auth import SuccessRedirectMixin

        view = SuccessRedirectMixin()
        view.request = RequestFactory().post('/auth/2FA/', {'modal_type': 'no-parent'})
        view.command_response = lambda command, **kwargs: (command, kwargs)
        return view.success_response()

    def test_default_is_the_setting(self):
        assert self._response() == ('redirect', {'url': settings.LOGIN_REDIRECT_URL})

    @override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.LandingCustomise')
    def test_the_hook_decides(self):
        assert self._response() == ('redirect', {'url': '/landing/'})


XHR = dict(content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')
OTHER_USER = {'username': 'other@test.com', 'password': 'other-secret'}


def _logged_in(client):
    return BACKEND_SESSION_KEY in client.session


class DeviceOwnershipTest(UserMixin, TestCase):
    """A user's devices page changes that user's devices only, and only for a signed-in user."""

    def _remove_passkey(self, client, credential):
        return client.post(reverse('auth:user_devices'),
                           data=json.dumps({'button': 'confirm_remove_webauthn', 'id': credential.id}), **XHR)

    def test_nobody_else_can_remove_a_users_passkey(self):
        victim = self.create_user()
        credential = WebauthnCredential.objects.create(user=victim, rp_id='localhost', credential_id='eA',
                                                       sign_count=0)
        other = self.client_class()
        other.force_login(self.create_user(**OTHER_USER))
        self._remove_passkey(other, credential)
        self._remove_passkey(self.client_class(), credential)  # signed out
        assert WebauthnCredential.objects.filter(id=credential.id).exists()
        # So the victim's password alone is still held at the second factor.
        self.client.post(reverse('auth:login'), test_user)
        assert not _logged_in(self.client)

    def test_a_user_can_remove_their_own_passkey(self):
        user = self.create_user()
        credential = WebauthnCredential.objects.create(user=user, rp_id='localhost', credential_id='eA', sign_count=0)
        self.login_as(user)
        self._remove_passkey(self.client, credential)
        assert not WebauthnCredential.objects.filter(id=credential.id).exists()

    def test_nobody_else_can_remove_a_users_trusted_device(self):
        victim = self.create_user()
        cookie = RememberDeviceCookie.objects.create(user=victim, active=True, name='laptop')
        other = self.client_class()
        other.force_login(self.create_user(**OTHER_USER))
        for url in ('auth:user_devices', 'auth:confirm_remember'):
            other.post(reverse(url), data=json.dumps({'button': 'remove_device', 'id': cookie.id}), **XHR)
        assert RememberDeviceCookie.objects.filter(id=cookie.id).exists()

    def test_the_devices_page_is_for_a_signed_in_user(self):
        response = self.client.get(reverse('auth:user_devices'))
        assert response.status_code == 302


class RememberAllowedTest(UserMixin, TestCase):
    """A user the site does not let trust a device cannot trust one by posting to the step directly."""

    def test_a_user_not_allowed_to_remember_cannot_trust_a_device(self):
        # examples.customise.ExampleCustomise refuses "remember" to ian5.
        user = self.create_user(username='ian5', password='ian5-secret')
        self.client.force_login(user)
        response = self.client.post(reverse('auth:confirm_remember'), {'name': 'laptop'}, HTTP_USER_AGENT='test')
        assert response.status_code == 403
        assert not RememberDeviceCookie.objects.filter(user=user).exists()


@override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.ShortTrustCustomise')
class ExpiredDevicesTest(UserMixin, TestCase):
    """Devices whose trust has run out do not fill the max_cookies limit."""

    def test_expired_devices_make_room_for_a_new_one(self):
        user = self.create_TOTP_user()
        for n in range(2):
            cookie = RememberDeviceCookie.objects.create(user=user, active=True, name=f'old{n}')
            RememberDeviceCookie.objects.filter(id=cookie.id).update(
                created=cookie.created - datetime.timedelta(days=5))
        self.login_as(user)
        self.client.post(reverse('auth:confirm_remember'), {'name': 'new'}, HTTP_USER_AGENT='test')
        assert list(RememberDeviceCookie.objects.filter(user=user).values_list('name', flat=True)) == ['new']

    def test_a_device_still_trusted_is_kept(self):
        user = self.create_TOTP_user()
        RememberDeviceCookie.objects.create(user=user, active=True, name='current')
        RememberDeviceCookie.remove_expired(user)
        assert RememberDeviceCookie.objects.filter(user=user).count() == 1


class Remove2FATest(UserMixin, TestCase):
    """Remove 2FA removes every second factor, passkeys included."""

    def test_remove_2fa_removes_passkeys_too(self):
        user = self.create_TOTP_user()
        WebauthnCredential.objects.create(user=user, rp_id='other.example', credential_id='eA', sign_count=0)
        RememberDeviceCookie.objects.create(user=user, active=True, name='laptop')
        self.login_as(user)
        self.client.post(reverse('auth:remove_2fa'), data=json.dumps({'button': 'confirm'}), **XHR)
        assert not WebauthnCredential.objects.filter(user=user).exists()
        assert not user.totpdevice_set.exists()
        assert not RememberDeviceCookie.objects.filter(user=user).exists()


class SignedInAddsAnAppTest(UserMixin, TestCase):
    """A passkey user may add an authenticator app once they have used the passkey, not from a trusted device."""

    def _user(self, method):
        user = self.create_user()
        WebauthnCredential.objects.create(user=user, rp_id='localhost', credential_id='eA', sign_count=0)
        self.login_as(user, method=method)

    def test_shown_a_qr_code_once_proved(self):
        self._user('2fa')
        assert b'<svg' in self.client.get(reverse('auth:change_2fa')).content

    def test_a_trusted_device_session_cannot_enrol_at_the_2fa_step(self):
        self._user('cookie')
        assert b'<svg' not in self.client.get(reverse('auth:auth_2fa')).content
        assert not TOTPDevice.objects.exists()


class PartLoginLockoutTest(UserMixin, TestCase):
    """A half-finished login does not stop wrong passwords counting towards the lockout."""

    def test_wrong_passwords_count_after_another_accounts_correct_one(self):
        self.create_TOTP_user()  # its correct password parks a part login
        victim = self.create_user(**OTHER_USER)
        self.client.post(reverse('auth:login'), test_user)
        assert self.client.session.get(CookieBackend.part_login_key) == test_user['username']
        for n in range(3):
            self.client.post(reverse('auth:login'), {'username': OTHER_USER['username'], 'password': f'wrong{n}'})
        assert FailedLoginAttempt.objects.filter(user=victim).exists()

    def test_the_part_login_is_cleared_once_signed_in(self):
        from django_otp.oath import TOTP

        user = self.create_TOTP_user()
        device = user.totpdevice_set.get()
        self.client.post(reverse('auth:login'), test_user)
        assert self.client.session.get(CookieBackend.part_login_key) == user.username
        token = TOTP(device.bin_key, device.step, device.t0, device.digits, device.drift).token()
        self.client.post(reverse('auth:auth_2fa'), {'code': str(token).zfill(6)})
        assert _logged_in(self.client)
        assert CookieBackend.part_login_key not in self.client.session


class MalformedCookieTest(UserMixin, TestCase):
    def test_a_malformed_trusted_device_cookie_is_ignored(self):
        user = self.create_TOTP_user()
        self.client.cookies[RememberDeviceCookie.cookie_name(user)] = 'abc:notanint'
        response = self.client.post(reverse('auth:login'), test_user)
        assert response.status_code == 200
        assert not _logged_in(self.client)


class WebAuthnOriginTest(TestCase):
    """The origin a passkey is checked against: http only on localhost and its subdomains."""

    def _origin(self, host, secure=False):
        view = WebAuthnMixin()
        view.request = RequestFactory().get('/', HTTP_HOST=host, secure=secure)
        return view.get_origin()

    @override_settings(ALLOWED_HOSTS=['*'])
    def test_localhost_and_its_subdomains_may_use_http(self):
        assert self._origin('localhost') == 'http://localhost'
        assert self._origin('localhost:8000') == 'http://localhost:8000'
        assert self._origin('tenant.app.localhost:8001') == 'http://tenant.app.localhost:8001'

    @override_settings(ALLOWED_HOSTS=['*'])
    def test_every_other_host_is_https(self):
        for host in ('example.com', 'localhost.example.com', 'localhost.example.com:8000', 'evil-localhost.com',
                     'notlocalhost', 'localhost.', 'tenant.localhost.', '[::1]:8000'):
            with self.subTest(host=host):
                assert self._origin(host) == 'https://' + host

    @override_settings(ALLOWED_HOSTS=['*'])
    def test_a_secure_request_is_https_even_on_localhost(self):
        assert self._origin('localhost', secure=True) == 'https://localhost'
        assert self._origin('tenant.app.localhost', secure=True) == 'https://tenant.app.localhost'


class PasswordResetSignInTest(UserMixin, TestCase):
    """Setting a new password from a reset link signs the user in, or sends them on to the second factor.

    A project may list a plain ModelBackend after the 2FA backend. For a user who owes a second factor, the 2FA
    backend parks a part login and returns None, and ModelBackend then accepts the password, so ``authenticate()``
    returns the user all the same. Signing that user in would skip the second factor.
    """
    two_backends = ['modal_2fa.auth.CookieBackend', 'django.contrib.auth.backends.ModelBackend']
    new_password = 'A new password 4 the reset'

    def reset_password(self, user):
        from django.contrib.auth.tokens import default_token_generator
        from django.utils.encoding import force_bytes
        from django.utils.http import urlsafe_base64_encode
        url = reverse('auth:password_reset_confirm', kwargs={
            'uidb64': urlsafe_base64_encode(force_bytes(user.pk)), 'token': default_token_generator.make_token(user)})
        response = self.client.get(url)  # swaps the token for one kept in the session, as Django's view does
        assert response.status_code == 302
        return self.client.post(response.url, {'new_password1': self.new_password, 'new_password2': self.new_password})

    def assert_sent_to_second_factor(self, response, user):
        assert response.status_code == 200
        assert SESSION_KEY not in self.client.session
        assert self.client.session[CookieBackend.part_login_key] == user.username
        assert reverse('auth:auth_2fa') in response.content.decode()
        user.refresh_from_db()
        assert user.check_password(self.new_password)

    def test_a_user_owing_a_second_factor_is_sent_to_it_with_two_backends(self):
        with override_settings(AUTHENTICATION_BACKENDS=self.two_backends):
            user = self.create_TOTP_user()
            self.assert_sent_to_second_factor(self.reset_password(user), user)

    def test_a_user_owing_a_second_factor_is_sent_to_it_with_one_backend(self):
        user = self.create_TOTP_user()
        self.assert_sent_to_second_factor(self.reset_password(user), user)

    def test_a_user_without_2fa_is_signed_in_with_two_backends(self):
        # Before the fix this raised "You have multiple authentication backends configured...".
        with override_settings(AUTHENTICATION_BACKENDS=self.two_backends):
            user = self.create_user()
            response = self.reset_password(user)
            assert response.status_code == 200
            assert self.client.session[SESSION_KEY] == str(user.pk)
            assert self.client.session[BACKEND_SESSION_KEY] in self.two_backends
            assert self.client.get(reverse('protected')).status_code == 200

    def test_a_user_without_2fa_is_signed_in_with_one_backend(self):
        user = self.create_user()
        self.reset_password(user)
        assert self.client.session[SESSION_KEY] == str(user.pk)
        assert self.client.get(reverse('protected')).status_code == 200

    def test_an_older_part_login_does_not_send_the_user_to_somebody_elses_second_factor(self):
        with override_settings(AUTHENTICATION_BACKENDS=self.two_backends):
            other = self.create_user(username='other@test.com')
            session = self.client.session
            session[CookieBackend.part_login_key] = other.username
            session.save()
            user = self.create_user()
            self.reset_password(user)
            assert self.client.session[SESSION_KEY] == str(user.pk)
            assert CookieBackend.part_login_key not in self.client.session

    def test_an_entra_only_user_is_not_signed_in_with_two_backends(self):
        with override_settings(AUTHENTICATION_BACKENDS=self.two_backends,
                               AUTHENTICATION_CUSTOMISATION='examples.tests.SsoOnlyCustomise'):
            user = self.create_TOTP_user()
            response = self.reset_password(user)
            assert response.status_code == 200
            assert SESSION_KEY not in self.client.session
            assert CookieBackend.part_login_key not in self.client.session


@override_settings(AUTHENTICATION_BACKENDS=PasswordResetSignInTest.two_backends)
class TwoBackendLoginTest(UserMixin, TestCase):
    """Signing in with a plain ModelBackend listed after the 2FA backend still asks for the second factor.

    The 2FA backend parks a part login and returns None, and ModelBackend then accepts the password, so the form is
    valid either way.
    """

    def test_a_user_owing_a_second_factor_is_sent_to_it(self):
        user = self.create_TOTP_user()
        response = self.client.post(reverse('auth:login'), test_user)
        assert response.status_code == 200
        assert SESSION_KEY not in self.client.session
        assert self.client.session[CookieBackend.part_login_key] == user.username
        assert reverse('auth:auth_2fa') in response.content.decode()
        assert self.client.get(reverse('protected')).status_code == 302

    def test_the_second_factor_then_signs_them_in(self):
        self.create_TOTP_user()
        self.client.post(reverse('auth:login'), test_user)
        response = self.client.post(reverse('auth:auth_2fa'), {'code': '154567'})
        assert response.status_code == 200
        assert self.client.session['authentication_method'] == '2fa'
        assert self.client.get(reverse('protected')).status_code == 200

    def test_a_user_without_2fa_is_signed_in(self):
        self.create_user()
        self.client.post(reverse('auth:login'), test_user)
        assert self.client.get(reverse('protected')).status_code == 200

    @override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.SsoOnlyCustomise')
    def test_an_entra_only_user_is_refused_without_counting_a_failure(self):
        user = self.create_user()
        self.client.post(reverse('auth:login'), test_user)
        assert SESSION_KEY not in self.client.session
        assert not FailedLoginAttempt.objects.filter(user=user).exists()




@override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.WagtailCustomise',
                   ROOT_URLCONF='examples.wagtail_test_urls',
                   MIDDLEWARE=wagtail_middleware)
class WagtailShadowUrlTest(UserMixin, TestCase):
    """Wagtail's own auth URLs are shadowed by the modal_2fa equivalents.

    The fake Wagtail admin returns 200 from every route, so a 302 here proves the
    modal_2fa pattern won the resolution.
    """

    def test_login_redirects_to_modal_preserving_next(self):
        response = self.client.get('/cms/login/?next=/cms/pages/')
        assert response.status_code == 302
        assert response.url == reverse('auth:login') + '?' + urlencode({'next': '/cms/pages/'})

    def test_login_drops_unsafe_next(self):
        # An off-site next falls back to the Wagtail admin root, never evil.com.
        response = self.client.get('/cms/login/?next=https://evil.com/')
        assert response.url == reverse('auth:login') + '?' + urlencode({'next': '/cms/'})

    def test_logout_accepts_post(self):
        # Wagtail's admin posts to its logout URL, so the shadow mounts LogoutView
        # itself rather than redirecting (a 302 would downgrade the POST to GET).
        self.client.force_login(self.create_user())
        response = self.client.post('/cms/logout/')
        assert response.status_code == 302
        assert '_auth_user_id' not in self.client.session

    def test_password_reset_urls_redirect_to_modal(self):
        for url in ('/cms/password_reset/',
                    '/cms/password_reset/done/',
                    '/cms/password_reset/confirm/MQ/abcd-efgh/'):
            response = self.client.get(url)
            assert response.status_code == 302, url
            assert response.url == reverse('auth:reset_password'), url
        response = self.client.get('/cms/password_reset/complete/')
        assert response.url == reverse('auth:login')


@override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.WagtailCustomise',
                   ROOT_URLCONF='examples.wagtail_test_urls',
                   MIDDLEWARE=wagtail_middleware)
class Wagtail2FAMiddlewareTest(UserMixin, TestCase):
    """The Wagtail admin is gated on a second factor, as AdminSite2FA gates Django's."""

    def _login(self, method=None):
        self.client.force_login(self.create_user())
        if method:
            session = self.client.session
            session['authentication_method'] = method
            session.save()

    def test_password_only_session_sent_to_2fa(self):
        self._login()
        response = self.client.get('/cms/pages/')
        assert response.status_code == 302
        assert response.url == reverse('auth:auth_2fa') + '?' + urlencode({'next': '/cms/pages/'})

    def test_full_path_including_query_is_preserved(self):
        self._login()
        response = self.client.get('/cms/pages/?ordering=title')
        assert response.url == reverse('auth:auth_2fa') + '?' + urlencode({'next': '/cms/pages/?ordering=title'})

    def test_verified_session_allowed(self):
        for method in ('2fa', 'microsoft'):
            with self.subTest(method=method):
                self._login(method)
                assert self.client.get('/cms/').status_code == 200
                self.client.logout()
                self.User.objects.all().delete()

    def test_cookie_session_is_not_a_second_factor(self):
        # A trusted-device cookie skips the 2FA step, so it must not open the CMS.
        self._login('cookie')
        assert self.client.get('/cms/').status_code == 302

    def test_anonymous_left_to_wagtail(self):
        # Wagtail redirects anonymous users itself (WAGTAILADMIN_LOGIN_URL); the
        # middleware must not intercept and mask that.
        assert self.client.get('/cms/').status_code == 200

    def test_shadowed_auth_urls_not_gated(self):
        # Otherwise an unverified user could never log out or reach the login modal.
        self._login()
        assert self.client.get('/cms/login/').url.startswith(reverse('auth:login'))
        assert self.client.get('/cms/password_reset/').url == reverse('auth:reset_password')

    def test_other_urls_untouched(self):
        self._login()
        assert self.client.get(reverse('protected')).status_code == 200

    def test_unenrolled_user_gets_choice_screen(self):
        # "CMS always requires 2FA": a device-less user pushed to auth:auth_2fa
        # now lands on the setup choice screen (passkey or authenticator app).
        self._login()
        redirect = self.client.get('/cms/pages/')
        response = self.client.get(redirect.url)
        assert response.status_code == 200
        content = response.content.decode()
        assert 'setup_passkey' in content
        assert 'setup_totp' in content
        assert TOTPDevice.objects.count() == 0


@override_settings(ROOT_URLCONF='examples.wagtail_off_test_urls', MIDDLEWARE=wagtail_middleware)
class WagtailDisabledTest(UserMixin, TestCase):
    """Without wagtail_admin_prefix nothing is registered and the middleware is inert."""

    def test_urls_not_shadowed(self):
        assert self.client.get('/cms/login/').status_code == 200

    def test_middleware_inert(self):
        self.client.force_login(self.create_user())
        assert self.client.get('/cms/').status_code == 200


@override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.WagtailCustomise')
class WagtailMisconfigurationTest(TestCase):
    """Misconfigurations that would silently weaken the gate fail loudly instead."""

    @override_settings(ROOT_URLCONF='examples.wagtail_misordered_test_urls')
    def test_wagtail_include_above_shadow_refused_at_startup(self):
        # Wagtail's real (unauthenticated) login wins the resolution, so the
        # middleware would gate the admin around a still-open login. Refuse.
        with self.assertRaisesMessage(ImproperlyConfigured, 'wagtailadmin_login'):
            Wagtail2FAMiddleware(lambda request: HttpResponse())

    @override_settings(ROOT_URLCONF='examples.wagtail_test_urls')
    def test_missing_request_user_refused(self):
        # Installed before AuthenticationMiddleware there is no request.user;
        # failing open here would switch the 2FA gate off silently.
        request = RequestFactory().get('/cms/pages/')
        with self.assertRaisesMessage(ImproperlyConfigured, 'AuthenticationMiddleware'):
            Wagtail2FAMiddleware.check_request(request)


class ManualTotpKeyTest(UserMixin, TestCase):
    """The enrolment screen shows the secret for typing in, not just the QR code."""

    def test_key_shown_matches_device(self):
        user = self.create_user()
        self.login_as(user, method='password')
        content = self.client.get(reverse('auth:change_2fa')).content.decode()
        device = TOTPDevice.objects.get(user=user, confirmed=False)
        from base64 import b32encode
        key = b32encode(device.bin_key).decode()
        grouped = ' '.join(key[i:i + 4] for i in range(0, len(key), 4))
        assert grouped in content
        assert key in device.config_url
        assert user.get_username() in content
        assert settings.OTP_TOTP_ISSUER in content


class SecurityNotificationTest(UserMixin, TestCase):
    """The account owner is emailed on every change to their sign-in security."""

    def _ajax(self, url_name, data):
        return self.client.post(reverse(url_name), data=json.dumps(data),
                                content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')

    def _passkey(self, user, name='Work laptop'):
        return WebauthnCredential.objects.create(user=user, rp_id='localhost', credential_public_key='AAAA',
                                                 credential_id='abc123', sign_count=0, name=name)

    def assert_one_email(self, user, *fragments):
        assert len(mail.outbox) == 1, [m.subject for m in mail.outbox]
        message = mail.outbox[0]
        assert message.to == [user.email]
        for fragment in fragments:
            assert fragment in message.body, message.body
        return message

    def test_passkey_added_from_devices(self):
        user = self.create_user()
        self.login_as(user)
        self._ajax('auth:user_devices', {'button': 'add_webauthn'})
        verified = mock.Mock(credential_public_key=b'pub', credential_id=b'cid', sign_count=0)
        with mock.patch('modal_2fa.webauthn.verify_registration_response', return_value=verified):
            self.client.post(reverse('auth:user_devices'),
                             {'ajax_method': 'register', 'data': json.dumps({'response': {}})},
                             HTTP_X_REQUESTED_WITH='XMLHttpRequest', HTTP_USER_AGENT='TestBrowser/1')
        message = self.assert_one_email(user, 'A passkey "', 'was added', 'TestBrowser/1', user.get_username())
        assert 'Security change' in message.subject

    def test_passkey_removed(self):
        user = self.create_user()
        credential = self._passkey(user)
        self.login_as(user)
        self._ajax('auth:user_devices', {'button': 'confirm_remove_webauthn', 'id': credential.id})
        self.assert_one_email(user, 'passkey "Work laptop" was removed')

    def test_removing_another_users_passkey_sends_nothing(self):
        other = self.create_user(username='other@test.com')
        credential = self._passkey(other)
        self.login_as(self.create_user())
        self._ajax('auth:user_devices', {'button': 'confirm_remove_webauthn', 'id': credential.id})
        assert WebauthnCredential.objects.filter(id=credential.id).exists()
        assert mail.outbox == []

    def test_first_passkey_at_login(self):
        user = self.create_user()
        self.client.post(reverse('auth:login'), test_user)
        self._ajax('auth:auth_2fa', {'button': 'setup_passkey'})
        verified = mock.Mock(credential_public_key=b'pub', credential_id=b'cid', sign_count=0)
        with mock.patch('modal_2fa.webauthn.verify_registration_response', return_value=verified):
            self.client.post(reverse('auth:auth_2fa'),
                             {'ajax_method': 'register', 'data': json.dumps({'response': {}})},
                             HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        self.assert_one_email(user, 'A passkey "', 'was added')

    def _enrol_totp_at_login(self):
        user = self.create_user()
        self.client.post(reverse('auth:login'), test_user)
        self._ajax('auth:auth_2fa', {'button': 'setup_totp'})
        device = TOTPDevice.objects.get(user=user, confirmed=False)
        for field, value in TEST_TOTP.items():
            setattr(device, field, value)
        device.t0 = int(time() - (30 * 3))
        device.save()
        return user

    def test_totp_enrolled_at_login(self):
        user = self._enrol_totp_at_login()
        self.client.post(reverse('auth:auth_2fa'), {'code': '154567'})
        self.assert_one_email(user, 'authenticator app was set up')

    def test_totp_verification_sends_nothing(self):
        # Verifying an existing factor isn't a change.
        self.create_TOTP_user()
        self.client.post(reverse('auth:login'), test_user)
        self.client.post(reverse('auth:auth_2fa'), {'code': '154567'})
        assert self.client.session['authentication_method'] == '2fa'
        assert mail.outbox == []

    def _change_2fa(self, user):
        self.client.get(reverse('auth:change_2fa'))
        device = TOTPDevice.objects.get(user=user, confirmed=False)
        for field, value in TEST_TOTP.items():
            setattr(device, field, value)
        device.t0 = int(time() - (30 * 3))
        device.save()
        self.client.post(reverse('auth:change_2fa'), {'code': '154567'})

    def test_totp_changed(self):
        user = self.create_TOTP_user()
        self.login_as(user)
        self._change_2fa(user)
        self.assert_one_email(user, 'authenticator app for your account was changed')

    def test_totp_set_up_by_passkey_user(self):
        user = self.create_user()
        self._passkey(user)
        self.login_as(user)
        self._change_2fa(user)
        self.assert_one_email(user, 'authenticator app was set up')

    def test_trusted_device_added_and_removed(self):
        user = self.create_TOTP_user()
        self.login_as(user)
        self.client.post(reverse('auth:confirm_remember'), {'name': 'Kitchen PC'}, HTTP_USER_AGENT='x')
        cookie = RememberDeviceCookie.objects.get(user=user)
        self.assert_one_email(user, 'trusted device "Kitchen PC" was added')
        mail.outbox.clear()
        self._ajax('auth:user_devices', {'button': 'remove_device', 'id': cookie.id})
        assert not RememberDeviceCookie.objects.filter(id=cookie.id).exists()
        self.assert_one_email(user, 'trusted device "Kitchen PC" was removed')

    def test_two_factor_removed(self):
        user = self.create_TOTP_user()
        self.login_as(user)
        self._ajax('auth:remove_2fa', {'button': 'confirm'})
        self.assert_one_email(user, 'Two-factor authentication was removed')

    def test_password_changed(self):
        user = self.create_user()
        self.login_as(user)
        self.client.post(reverse('auth:change_password'),
                         {'old_password': test_user['password'], 'new_password1': 'Xk9#pLm2qRt7!v',
                          'new_password2': 'Xk9#pLm2qRt7!v'})
        self.assert_one_email(user, 'password for your account was changed')

    def test_password_reset_link_notifies_but_invite_does_not(self):
        from django.contrib.auth.tokens import default_token_generator
        from django.utils.encoding import force_bytes
        from django.utils.http import urlsafe_base64_encode
        for url_name, expected in (('auth:password_reset_confirm', 1), ('auth:invite_user', 0)):
            with self.subTest(url=url_name):
                mail.outbox.clear()
                self.client.logout()
                user = self.create_user(username=f'{url_name}@test.com')
                uid = urlsafe_base64_encode(force_bytes(user.pk))
                token = default_token_generator.make_token(user)
                # Django's confirm view stashes the token in the session on GET and
                # expects the POST at the 'set-password' URL.
                self.client.get(reverse(url_name, kwargs={'uidb64': uid, 'token': token}))
                self.client.post(reverse(url_name, kwargs={'uidb64': uid, 'token': 'set-password'}),
                                 {'new_password1': 'Xk9#pLm2qRt7!v', 'new_password2': 'Xk9#pLm2qRt7!v'})
                user.refresh_from_db()
                assert user.check_password('Xk9#pLm2qRt7!v')
                assert len(mail.outbox) == expected

    def test_no_email_address_sends_nothing(self):
        user = self.create_TOTP_user()
        user.email = ''
        user.save()
        self.login_as(user)
        self._ajax('auth:remove_2fa', {'button': 'confirm'})
        assert mail.outbox == []
        assert not user.totpdevice_set.exists()

    @override_settings(AUTHENTICATION_CUSTOMISATION='examples.tests.QuietCustomise')
    def test_notifications_can_be_switched_off(self):
        user = self.create_TOTP_user()
        self.login_as(user)
        self._ajax('auth:remove_2fa', {'button': 'confirm'})
        assert mail.outbox == []
        assert not user.totpdevice_set.exists()

    def test_mail_failure_does_not_undo_the_change(self):
        user = self.create_TOTP_user()
        self.login_as(user)
        with mock.patch('modal_2fa.notify.send_mail', side_effect=ConnectionError('smtp down')), \
                self.assertLogs('modal_2fa', level='ERROR') as logs:
            response = self._ajax('auth:remove_2fa', {'button': 'confirm'})
        assert response.status_code == 200
        assert not user.totpdevice_set.exists()
        assert 'two_factor_removed' in logs.output[0]


class AdminReset2FATest(UserMixin, TestCase):
    """An administrator can strip a user's factors so they re-enrol at next login."""

    def _target(self):
        user = self.create_user(username='target@test.com')
        user.totpdevice_set.create(key=TEST_TOTP['key'], confirmed=True)
        user.totpdevice_set.create(key=TEST_TOTP['key'], confirmed=False)
        WebauthnCredential.objects.create(user=user, rp_id='other.example', credential_public_key='AAAA',
                                          credential_id='abc123', sign_count=0)
        RememberDeviceCookie.objects.create(user=user, active=True, name='laptop')
        FailedLoginAttempt.objects.create(user=user, failed_attempts=99,
                                          locked_time=timezone.now() + datetime.timedelta(hours=1))
        return user

    def _confirm(self, user):
        return self.client.post(reverse('auth:reset_user_2fa', args=[f'pk-{user.pk}']),
                                data=json.dumps({'button': 'confirm'}),
                                content_type='application/json', HTTP_X_REQUESTED_WITH='XMLHttpRequest')

    def test_confirm_screen_describes_what_goes(self):
        target = self._target()
        self.login_as(self.grant_user_admin(self.create_user()))
        content = self.client.get(reverse('auth:reset_user_2fa', args=[f'pk-{target.pk}'])).content.decode()
        assert 'target@test.com' in content
        assert 'their authenticator app' in content
        assert '1 passkey' in content
        assert '1 trusted device' in content

    def test_reset_removes_everything_and_notifies(self):
        target = self._target()
        self.login_as(self.grant_user_admin(self.create_user()))
        response = self._confirm(target)
        assert {'function': 'reload'} in response.json()
        assert not target.totpdevice_set.exists()
        assert not target.webauthn.exists()
        assert not RememberDeviceCookie.objects.filter(user=target).exists()
        assert not FailedLoginAttempt.objects.filter(user=target).exists()
        assert len(mail.outbox) == 1
        assert mail.outbox[0].to == [target.email]
        assert 'reset by an administrator' in mail.outbox[0].body
        # The user is back to first-time setup at their next login.
        self.client.logout()
        self.client.post(reverse('auth:login'), {'username': 'target@test.com', 'password': test_user['password']})
        content = self.client.get(reverse('auth:auth_2fa')).content.decode()
        assert 'setup_passkey' in content

    def test_plain_user_cannot_reset(self):
        target = self._target()
        self.login_as(self.create_user())
        with self.assertRaises(ModalException):
            self.client.get(reverse('auth:reset_user_2fa', args=[f'pk-{target.pk}']))
        with self.assertRaises(ModalException):
            self._confirm(target)
        assert target.totpdevice_set.filter(confirmed=True).exists()
        assert mail.outbox == []

    def test_anonymous_cannot_reset(self):
        target = self._target()
        with self.assertRaises(ModalException):
            self._confirm(target)
        assert target.totpdevice_set.filter(confirmed=True).exists()

    def test_button_in_user_admin_table(self):
        self.login_as(self.create_user(is_superuser=True, is_staff=True))
        content = self.client.get(reverse('auth:user_admin_modal')).content.decode()
        assert 'Reset 2FA' in content


class PasswordResetThrottleTest(UserMixin, TestCase):
    """Reset requests count toward the login lockout, so they can't be used to
    flood a mailbox or probe for accounts."""

    def _request(self, email=test_user['username']):
        return self.client.post(reverse('auth:reset_password'), {'email': email})

    @override_settings(AUTHENTICATION_USER_FAILED_ATTEMPTS=2, AUTHENTICATION_LOCKOUT_SECONDS=600)
    def test_known_email_is_throttled_per_account(self):
        user = self.create_user()
        for _ in range(3):
            self._request()
        assert len(mail.outbox) == 3
        response = self._request()
        assert len(mail.outbox) == 3
        assert 'Too many attempts' in response.content.decode()
        assert 'locked' not in response.content.decode().lower()   # nothing account-specific
        assert FailedLoginAttempt.objects.get(user=user).locked_time is not None
        # The lockout carries over to the login form too.
        response = self.client.post(reverse('auth:login'), test_user)
        assert '_auth_user_id' not in self.client.session

    @override_settings(AUTHENTICATION_IP_FAILED_ATTEMPTS=2, AUTHENTICATION_LOCKOUT_SECONDS=600)
    def test_unknown_emails_are_throttled_per_ip(self):
        for n in range(3):
            response = self._request(f'nobody{n}@test.com')
            assert 'Too many attempts' not in response.content.decode()
        response = self._request('nobody99@test.com')
        assert 'Too many attempts' in response.content.decode()
        assert mail.outbox == []
        assert FailedLoginAttempt.objects.get(user__isnull=True).locked_time is not None

    @override_settings(AUTHENTICATION_IP_FAILED_ATTEMPTS=2, AUTHENTICATION_LOCKOUT_SECONDS=600)
    def test_response_does_not_distinguish_known_from_unknown(self):
        self.create_user()
        known = self._request().content.decode()
        unknown = self._request('nobody@test.com').content.decode()
        assert known == unknown

    @override_settings(AUTHENTICATION_USER_FAILED_ATTEMPTS=2, AUTHENTICATION_LOCKOUT_SECONDS=600)
    def test_locked_account_gets_no_reset_email(self):
        user = self.create_user()
        FailedLoginAttempt.objects.create(user=user, failed_attempts=3,
                                          locked_time=timezone.now() + datetime.timedelta(minutes=5))
        response = self._request()
        assert 'Too many attempts' in response.content.decode()
        assert mail.outbox == []
