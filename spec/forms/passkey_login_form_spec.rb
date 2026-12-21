require 'rails_helper'

RSpec.describe PasskeyLoginForm do
  include PasskeyHelper

  let(:user) { create(:user) }
  let(:passkey) { create_passkey(user:) }
  let(:challenge) { passkey_challenge }
  let(:assertion) { passkey.assertion }
  let(:webauthn_error) { nil }
  let(:params) { assertion }

  subject(:form) do
    PasskeyLoginForm.new(protocol: 'http://', challenge:, webauthn_error:, **params)
  end

  before do
    allow(IdentityConfig.store).to receive(:domain_name)
      .and_return(PasskeyHelper::PASSKEY_DOMAIN_NAME)
  end

  describe '#submit' do
    subject(:result) { form.submit }

    context 'with a valid assertion from a passkey that verified the user' do
      it 'is successful' do
        expect(result.to_h).to eq(
          success: true,
          webauthn_configuration_id: passkey.webauthn_configuration.id,
          frontend_error: nil,
          webauthn_aaguid: nil,
          webauthn_transports: ['internal', 'hybrid'],
          authenticator_data_flags: {
            up: true, uv: true, be: false, bs: false, at: false, ed: false
          },
        )
      end

      it 'identifies the user from the credential' do
        result

        expect(form.user).to eq(user)
        expect(form.webauthn_configuration).to eq(passkey.webauthn_configuration)
      end

      context 'when another account has a credential with the same ID' do
        before do
          create(
            :webauthn_configuration,
            :platform_authenticator,
            credential_id: passkey.webauthn_configuration.credential_id,
            credential_public_key: create_passkey(user: create(:user))
              .webauthn_configuration.credential_public_key,
          )
        end

        it 'identifies the user whose public key verifies the signature' do
          expect(result.success?).to eq(true)
          expect(form.user).to eq(user)
        end
      end
    end

    context 'when the authenticator did not verify the user' do
      let(:assertion) { passkey.assertion(user_verified: false) }

      it 'is unsuccessful' do
        expect(result.to_h).to include(
          success: false,
          error_details: { authenticator_data: { user_not_verified: true } },
          authenticator_data_flags: include(up: true, uv: false),
        )
        expect(result.first_error_message).to eq(t('errors.sign_in.passkey.general'))
      end
    end

    context 'when the credential is not a platform authenticator' do
      let(:passkey) { create_passkey(user:, platform_authenticator: false) }

      it 'is unsuccessful, as though the credential does not exist' do
        expect(result.to_h).to include(
          success: false,
          error_details: { credential_id: { not_found: true } },
          webauthn_configuration_id: nil,
        )
        expect(form.user).to be_nil
      end
    end

    context 'when the credential does not belong to any account' do
      before { passkey.webauthn_configuration.destroy! }

      it 'is unsuccessful' do
        expect(result.to_h).to include(
          success: false,
          error_details: { credential_id: { not_found: true } },
        )
        expect(result.first_error_message).to eq(t('errors.sign_in.passkey.not_found'))
        expect(form.user).to be_nil
      end
    end

    context 'when the assertion was signed for a different challenge' do
      let(:assertion) { passkey.assertion(challenge: passkey_challenge.reverse) }

      it 'is unsuccessful' do
        expect(result.to_h).to include(
          success: false,
          error_details: { authenticator_data: { invalid_authenticator_data: true } },
        )
        expect(form.user).to be_nil
      end
    end

    context 'when the assertion was signed by a different passkey' do
      let(:other_passkey) { create_passkey(user: create(:user)) }
      let(:assertion) do
        other_passkey.assertion.merge(
          credential_id: passkey.webauthn_configuration.credential_id,
        )
      end

      it 'is unsuccessful' do
        expect(result.to_h).to include(
          success: false,
          error_details: { authenticator_data: { invalid_authenticator_data: true } },
        )
        expect(form.user).to be_nil
      end
    end

    context 'when the assertion was made for a different origin' do
      before do
        allow(IdentityConfig.store).to receive(:domain_name).and_return('example.com')
      end

      it 'is unsuccessful' do
        expect(result.to_h).to include(
          success: false,
          error_details: { authenticator_data: { invalid_authenticator_data: true } },
        )
      end
    end

    context 'when there is no challenge in the session' do
      let(:challenge) { nil }

      it 'is unsuccessful' do
        expect(result.to_h).to include(
          success: false,
          error_details: { challenge: { blank: true } },
        )
        expect(form.user).to be_nil
      end
    end

    context 'when the assertion is malformed' do
      let(:params) do
        assertion.merge(authenticator_data: 'malformed', client_data_json: 'malformed')
      end

      it 'is unsuccessful' do
        expect(result.to_h).to include(
          success: false,
          error_details: { authenticator_data: { invalid_authenticator_data: true } },
        )
      end
    end

    context 'when the browser reported an error' do
      let(:webauthn_error) { 'SecurityError' }
      let(:params) { {} }

      it 'is unsuccessful' do
        expect(result.to_h).to include(
          success: false,
          frontend_error: 'SecurityError',
          webauthn_configuration_id: nil,
        )
        expect(result.first_error_message).to eq(t('errors.sign_in.passkey.general'))
      end
    end
  end
end
