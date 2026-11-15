# SPDX-License-Identifier: Apache-2.0
"""WebAuthn challenges must survive across Gunicorn workers (DB-backed, not LocMemCache)."""
from datetime import timedelta
from unittest.mock import MagicMock, patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase
from django.utils import timezone
from rest_framework import status
from rest_framework.test import APIClient

from hvt.apps.authentication.models import UserPasskeyCredential, WebAuthnChallenge
from hvt.apps.authentication.passkey_views import _b64url_encode
from hvt.apps.organizations.models import APIKey, Organization, Project

User = get_user_model()


def _registration_verification():
    verification = MagicMock()
    verification.credential_id = b"new_credential_id"
    verification.credential_public_key = b"new_public_key"
    verification.sign_count = 0
    verification.aaguid = None
    verification.credential_backed_up = False
    return verification


def _attestation_payload(challenge_key=None):
    payload = {
        "id": _b64url_encode(b"new_credential_id"),
        "rawId": _b64url_encode(b"new_credential_id"),
        "response": {
            "clientDataJSON": _b64url_encode(b"{}"),
            "attestationObject": _b64url_encode(b"attestation"),
        },
        "type": "public-key",
        "name": "Test Passkey",
    }
    if challenge_key is not None:
        payload["challenge_key"] = challenge_key
    return payload


class ControlPlanePasskeyChallengeTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.org = Organization.objects.create(name="Challenge Org", slug="challenge-org")
        self.user = User.objects.create_user(
            email="owner@challenge.example.com",
            password="TestPassword123!",
            organization=self.org,
        )
        self.client.force_authenticate(user=self.user)

    def _options(self):
        response = self.client.post("/api/v1/auth/passkey/register/options/")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        return response.json()

    def test_options_returns_challenge_key_and_persists_challenge(self):
        data = self._options()
        self.assertIn("challenge_key", data)
        record = WebAuthnChallenge.objects.get(id=data["challenge_key"])
        self.assertEqual(record.purpose, WebAuthnChallenge.Purpose.CONTROL_REGISTRATION)
        self.assertEqual(record.user_id, self.user.id)
        self.assertTrue(record.is_valid())

    @patch("webauthn.verify_registration_response")
    def test_register_verify_succeeds_after_cache_clear(self, mock_verify):
        """Simulates options and verify landing on different Gunicorn workers."""
        mock_verify.return_value = _registration_verification()
        data = self._options()
        cache.clear()

        response = self.client.post(
            "/api/v1/auth/passkey/register/verify/",
            _attestation_payload(data["challenge_key"]),
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertTrue(UserPasskeyCredential.objects.filter(user=self.user).exists())
        self.assertFalse(WebAuthnChallenge.objects.filter(id=data["challenge_key"]).exists())

    @patch("webauthn.verify_registration_response")
    def test_register_verify_without_challenge_key_uses_latest(self, mock_verify):
        """Older SDKs do not echo challenge_key; the latest live challenge is used."""
        mock_verify.return_value = _registration_verification()
        self._options()
        cache.clear()

        response = self.client.post(
            "/api/v1/auth/passkey/register/verify/",
            _attestation_payload(),
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)

    def test_register_verify_rejects_expired_challenge(self):
        data = self._options()
        WebAuthnChallenge.objects.filter(id=data["challenge_key"]).update(
            expires_at=timezone.now() - timedelta(seconds=1)
        )

        response = self.client.post(
            "/api/v1/auth/passkey/register/verify/",
            _attestation_payload(data["challenge_key"]),
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(response.json()["code"], "challenge_expired")

    @patch("webauthn.verify_registration_response")
    def test_register_challenge_is_single_use(self, mock_verify):
        mock_verify.return_value = _registration_verification()
        data = self._options()
        payload = _attestation_payload(data["challenge_key"])

        first = self.client.post("/api/v1/auth/passkey/register/verify/", payload, format="json")
        self.assertEqual(first.status_code, status.HTTP_201_CREATED)

        second = self.client.post("/api/v1/auth/passkey/register/verify/", payload, format="json")
        self.assertEqual(second.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(second.json()["code"], "challenge_expired")

    def test_register_verify_rejects_other_users_challenge(self):
        data = self._options()
        other = User.objects.create_user(
            email="other@challenge.example.com",
            password="TestPassword123!",
            organization=self.org,
        )
        self.client.force_authenticate(user=other)

        response = self.client.post(
            "/api/v1/auth/passkey/register/verify/",
            _attestation_payload(data["challenge_key"]),
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(response.json()["code"], "challenge_expired")

    def test_register_verify_rejects_garbage_challenge_key(self):
        response = self.client.post(
            "/api/v1/auth/passkey/register/verify/",
            _attestation_payload("not-a-uuid"),
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(response.json()["code"], "challenge_expired")

    @patch("webauthn.verify_authentication_response")
    def test_auth_verify_succeeds_after_cache_clear(self, mock_verify):
        verification = MagicMock()
        verification.new_sign_count = 1
        mock_verify.return_value = verification
        UserPasskeyCredential.objects.create(
            user=self.user,
            name="Existing",
            credential_id=_b64url_encode(b"existing_cred"),
            public_key=_b64url_encode(b"existing_key"),
            sign_count=0,
        )
        self.client.force_authenticate(user=None)
        self.client.credentials()

        options = self.client.post("/api/v1/auth/passkey/authenticate/options/", {}, format="json")
        self.assertEqual(options.status_code, status.HTTP_200_OK)
        challenge_key = options.json()["challenge_key"]
        cache.clear()

        response = self.client.post(
            "/api/v1/auth/passkey/authenticate/verify/",
            {
                "challenge_key": challenge_key,
                "credential": {
                    "id": _b64url_encode(b"existing_cred"),
                    "rawId": _b64url_encode(b"existing_cred"),
                    "response": {
                        "clientDataJSON": _b64url_encode(b"{}"),
                        "authenticatorData": _b64url_encode(b"{}"),
                        "signature": _b64url_encode(b"sig"),
                    },
                    "type": "public-key",
                },
            },
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertIn("access", response.json())
        self.assertFalse(WebAuthnChallenge.objects.filter(id=challenge_key).exists())

    def test_expired_challenges_are_pruned_on_issue(self):
        stale = WebAuthnChallenge.objects.create(
            purpose=WebAuthnChallenge.Purpose.CONTROL_REGISTRATION,
            user=self.user,
            challenge=_b64url_encode(b"stale"),
            expires_at=timezone.now() - timedelta(seconds=1),
        )
        self._options()
        self.assertFalse(WebAuthnChallenge.objects.filter(id=stale.id).exists())


class RuntimePasskeyChallengeTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.org = Organization.objects.create(name="Runtime Challenge Org", slug="runtime-challenge-org")
        self.project = Project.objects.create(
            organization=self.org,
            name="Runtime App",
            slug="runtime-app",
            frontend_url="https://app.runtime.example.com",
        )
        self.other_project = Project.objects.create(
            organization=self.org,
            name="Other App",
            slug="other-app",
            frontend_url="https://other.runtime.example.com",
        )
        self.user = User.objects.create_user(
            email="member@runtime.example.com",
            password="TestPassword123!",
            organization=self.org,
            project=self.project,
        )
        self.api_key = APIKey.objects.create(
            organization=self.org,
            project=self.project,
            key_type=APIKey.KeyType.RUNTIME,
            environment=APIKey.Environment.TEST,
            prefix="rtchal01",
            hashed_key=APIKey.hash_key("hvt_test_rtchal01_secret123"),
            scopes=["auth:runtime"],
        )
        self.other_api_key = APIKey.objects.create(
            organization=self.org,
            project=self.other_project,
            key_type=APIKey.KeyType.RUNTIME,
            environment=APIKey.Environment.TEST,
            prefix="rtother1",
            hashed_key=APIKey.hash_key("hvt_test_rtother1_secret123"),
            scopes=["auth:runtime"],
        )

    @patch("webauthn.verify_registration_response")
    def test_runtime_register_verify_succeeds_after_cache_clear(self, mock_verify):
        mock_verify.return_value = _registration_verification()
        self.client.force_authenticate(user=self.user)
        options = self.client.post(
            "/api/v1/auth/runtime/passkey/register/options/",
            HTTP_X_API_KEY="hvt_test_rtchal01_secret123",
        )
        self.assertEqual(options.status_code, status.HTTP_200_OK)
        challenge_key = options.json()["challenge_key"]
        cache.clear()

        response = self.client.post(
            "/api/v1/auth/runtime/passkey/register/verify/",
            _attestation_payload(challenge_key),
            format="json",
            HTTP_X_API_KEY="hvt_test_rtchal01_secret123",
        )
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        record = WebAuthnChallenge.objects.filter(id=challenge_key).first()
        self.assertIsNone(record)

    def test_runtime_auth_challenge_rejected_for_other_project(self):
        challenge = WebAuthnChallenge.objects.create(
            purpose=WebAuthnChallenge.Purpose.RUNTIME_AUTHENTICATION,
            project=self.other_project,
            challenge=_b64url_encode(b"cross_project"),
            expires_at=timezone.now() + timedelta(seconds=300),
        )
        UserPasskeyCredential.objects.create(
            user=self.user,
            name="Existing",
            credential_id=_b64url_encode(b"runtime_cred"),
            public_key=_b64url_encode(b"runtime_key"),
            sign_count=0,
        )

        response = self.client.post(
            "/api/v1/auth/runtime/passkey/authenticate/verify/",
            {
                "challenge_key": str(challenge.id),
                "credential": {
                    "id": _b64url_encode(b"runtime_cred"),
                    "rawId": _b64url_encode(b"runtime_cred"),
                    "response": {
                        "clientDataJSON": _b64url_encode(b"{}"),
                        "authenticatorData": _b64url_encode(b"{}"),
                        "signature": _b64url_encode(b"sig"),
                    },
                    "type": "public-key",
                },
            },
            format="json",
            HTTP_X_API_KEY="hvt_test_rtchal01_secret123",
        )
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(response.json()["code"], "challenge_expired")