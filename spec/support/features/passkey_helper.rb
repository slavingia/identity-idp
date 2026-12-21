require 'webauthn/fake_client'

# Helpers for signing in with a passkey from the sign-in page.
#
# Unlike the fixtures in WebAuthnHelper, credentials and assertions here are generated and signed at
# runtime by a software authenticator, so they're verified for real by the server and can assert
# that the user was verified (biometric or device PIN).
module PasskeyHelper
  PASSKEY_DOMAIN_NAME = 'localhost:3000'.freeze
  PASSKEY_ORIGIN = "http://#{PASSKEY_DOMAIN_NAME}".freeze

  # A software authenticator holding a single passkey, enrolled for the given user as face or touch
  # unlock unless `platform_authenticator` is false.
  class Passkey
    attr_reader :client, :challenge, :webauthn_configuration

    def initialize(user:, challenge:, platform_authenticator: true)
      @client = WebAuthn::FakeClient.new(PASSKEY_ORIGIN, encoding: :base64)
      @challenge = challenge
      attestation = client.create(challenge: encoded_challenge, user_verified: true)
      credential = WebAuthn::AuthenticatorAttestationResponse.new(
        attestation_object: Base64.strict_decode64(attestation['response']['attestationObject']),
        client_data_json: Base64.strict_decode64(attestation['response']['clientDataJSON']),
      ).credential
      @webauthn_configuration = FactoryBot.create(
        :webauthn_configuration,
        *(platform_authenticator ? [:platform_authenticator] : []),
        user:,
        credential_id: Base64.strict_encode64(credential.id),
        credential_public_key: Base64.strict_encode64(credential.public_key),
      )
    end

    # The values a browser submits after a WebAuthn assertion, as base64-encoded strings.
    def assertion(challenge: self.challenge, user_verified: true)
      result = client.get(challenge: encoded_challenge(challenge), user_verified:)
      {
        credential_id: result['rawId'],
        authenticator_data: result['response']['authenticatorData'],
        client_data_json: result['response']['clientDataJSON'],
        signature: result['response']['signature'],
      }
    end

    private

    def encoded_challenge(challenge = self.challenge)
      Base64.strict_encode64(challenge.pack('c*'))
    end
  end

  # The challenge in the format stored in the session, an array of bytes.
  def passkey_challenge
    [130, 189, 118, 175, 4, 84, 80, 118, 106, 163, 161, 68, 35, 246, 37, 2]
  end

  def create_passkey(user:, **options)
    Passkey.new(user:, challenge: passkey_challenge, **options)
  end

  def mock_passkey_sign_in_challenge
    allow(PasskeyLoginForm).to receive(:domain_name).and_return(PASSKEY_DOMAIN_NAME)
    allow(WebAuthn::Credential).to receive(:options_for_get).and_return(
      instance_double(
        WebAuthn::PublicKeyCredential::RequestOptions,
        challenge: passkey_challenge.pack('c*'),
      ),
    )
  end

  # Replaces the browser's WebAuthn API so that the next request for a passkey resolves with the
  # given assertion, as though the user had approved it with their face or fingerprint.
  def mock_browser_passkey(assertion)
    page.execute_script(<<~JS)
      (() => {
        const toArrayBuffer = (base64) => Uint8Array.from(atob(base64), (c) => c.charCodeAt(0)).buffer;
        navigator.credentials.get = () => Promise.resolve({
          rawId: toArrayBuffer(#{assertion[:credential_id].to_json}),
          response: {
            authenticatorData: toArrayBuffer(#{assertion[:authenticator_data].to_json}),
            clientDataJSON: toArrayBuffer(#{assertion[:client_data_json].to_json}),
            signature: toArrayBuffer(#{assertion[:signature].to_json}),
          },
        });
      })();
    JS
  end

  # Replaces the browser's WebAuthn API so that the next request for a passkey is rejected, as
  # though the user had dismissed the browser's passkey dialog.
  def mock_browser_passkey_dismissed
    page.execute_script(<<~JS)
      navigator.credentials.get = () => Promise.reject(new DOMException('', 'NotAllowedError'));
    JS
  end

  def click_passkey_sign_in_button
    click_button t('account.login.passkey')
  end
end
