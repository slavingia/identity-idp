require 'rails_helper'

RSpec.describe Users::PasskeyLoginController do
  include PasskeyHelper

  let(:feature_enabled) { true }
  let(:user) { create(:user) }
  let(:passkey) { create_passkey(user:) }
  let(:session_challenge) { passkey_challenge }
  let(:params) { passkey.assertion }

  before do
    allow(FeatureManagement).to receive(:passkey_sign_in_enabled?).and_return(feature_enabled)
    allow(PasskeyLoginForm).to receive(:domain_name)
      .and_return(PasskeyHelper::PASSKEY_DOMAIN_NAME)
    stub_analytics
    stub_attempts_tracker
    controller.session[:passkey_sign_in_challenge] = session_challenge
  end

  describe 'POST create' do
    subject(:response) { post :create, params: }

    context 'when the feature is disabled' do
      let(:feature_enabled) { false }

      it 'renders not found and does not sign the user in' do
        expect(response).to be_not_found
        expect(controller.current_user).to be_nil
      end
    end

    context 'when the user is already signed in' do
      before { stub_sign_in }

      it 'redirects to the account page' do
        expect(response).to redirect_to(account_url)
      end
    end

    context 'with a valid passkey assertion' do
      it 'signs the user in as fully authenticated' do
        response

        expect(controller.current_user).to eq(user)
        expect(controller.user_session[TwoFactorAuthenticatable::NEED_AUTHENTICATION])
          .to eq false
        expect(controller.auth_methods_session.auth_events).to match(
          [
            {
              auth_method: TwoFactorAuthenticatable::AuthMethod::WEBAUTHN_PLATFORM,
              at: kind_of(ActiveSupport::TimeWithZone),
            },
          ],
        )
      end

      it 'redirects to the account page' do
        expect(response).to redirect_to(account_url)
      end

      it 'tracks the sign in' do
        response

        expect(@analytics).to have_logged_event(
          :passkey_sign_in_submitted,
          success: true,
          user_locked_out: false,
          new_device: true,
          sp_request_url_present: false,
          webauthn_configuration_id: passkey.webauthn_configuration.id,
          authenticator_data_flags: hash_including(up: true, uv: true),
        )
        expect(@analytics).to have_logged_event(
          'Multi-Factor Authentication',
          success: true,
          multi_factor_auth_method: TwoFactorAuthenticatable::AuthMethod::WEBAUTHN_PLATFORM,
          new_device: true,
          passkey_sign_in: true,
        )
        expect(@analytics).to have_logged_event(
          'User marked authenticated',
          authentication_type: :valid_2fa,
        )
      end

      it 'sets and then unsets new device session value' do
        expect(controller).to receive(:set_new_device_session).with(nil).ordered
        expect(controller).to receive(:set_new_device_session).with(false).ordered

        response
      end

      it 'creates a sign in event' do
        expect { response }.to change { user.events.where(event_type: :sign_in_after_2fa).count }
          .by(1)
      end

      it 'does not allow the challenge to be used again' do
        response

        expect(controller.session[:passkey_sign_in_challenge]).to be_nil
      end

      context 'when signing in from a known device' do
        let(:user) { create(:user, :with_authenticated_device) }

        before do
          cookies[:device] = user.devices.last.cookie_uuid
        end

        it 'tracks that the device is not new' do
          response

          expect(@analytics).to have_logged_event(
            :passkey_sign_in_submitted,
            success: true,
            new_device: false,
          )
        end
      end

      context 'when the user has not accepted the most recent rules of use' do
        let(:user) do
          create(:user, accepted_terms_at: IdentityConfig.store.rules_of_use_updated_at - 1.year)
        end

        it 'redirects to the rules of use' do
          expect(response).to redirect_to(rules_of_use_url)
        end
      end

      context 'when a partner requests verified attributes for a verified user' do
        let(:user) { create(:user, profiles: [create(:profile, :verified, :active)]) }
        let(:service_provider) { create(:service_provider) }

        before do
          controller.session[:sp] = {
            acr_values: Saml::Idp::Constants::IAL2_AUTHN_CONTEXT_CLASSREF,
            issuer: service_provider.issuer,
          }
        end

        it 'asks for the password, which is needed to decrypt the verified attributes' do
          expect(response).to redirect_to(capture_password_url)
        end
      end

      context 'when the user is locked out from too many failed authentication attempts' do
        let(:user) { create(:user, second_factor_locked_at: Time.zone.now) }

        it 'does not sign the user in' do
          expect(response).to render_template('two_factor_authentication/_locked')
          expect(controller.current_user).to be_nil
          expect(@analytics).to have_logged_event(
            :passkey_sign_in_submitted,
            success: true,
            user_locked_out: true,
          )
        end
      end

      context 'when the user is banned' do
        before do
          allow(controller).to receive(:user_is_banned?).and_return(true)
        end

        it 'signs the user out and redirects to the banned page' do
          expect(response).to redirect_to(banned_user_url)
          expect(controller.current_user).to be_nil
          expect(@analytics).to have_logged_event(:banned_user_redirect)
          expect(@analytics).not_to have_logged_event('User marked authenticated')
        end
      end

      context 'when the user has a pending request to delete their account' do
        before do
          allow(controller).to receive(:pending_account_reset_request).and_return(
            instance_double(DestructiveAccountResetRequest),
          )
        end

        it 'redirects to the pending request without marking the session as authenticated' do
          expect(response).to redirect_to(account_reset_pending_url)
          expect(@analytics).not_to have_logged_event('User marked authenticated')
        end
      end
    end

    context 'when the authenticator did not verify the user' do
      let(:params) { passkey.assertion(user_verified: false) }

      it 'does not sign the user in' do
        expect(response).to redirect_to(new_user_session_url)
        expect(flash[:error]).to eq(t('errors.sign_in.passkey.general'))
        expect(controller.current_user).to be_nil
        expect(@analytics).to have_logged_event(
          :passkey_sign_in_submitted,
          success: false,
          error_details: { authenticator_data: { user_not_verified: true } },
        )
      end
    end

    context 'when the passkey is a security key' do
      let(:passkey) { create_passkey(user:, platform_authenticator: false) }

      it 'does not sign the user in' do
        expect(response).to redirect_to(new_user_session_url)
        expect(controller.current_user).to be_nil
      end
    end

    context 'when the passkey does not belong to any account' do
      before { passkey.webauthn_configuration.destroy! }

      it 'does not sign the user in' do
        expect(response).to redirect_to(new_user_session_url)
        expect(flash[:error]).to eq(t('errors.sign_in.passkey.not_found'))
        expect(controller.current_user).to be_nil
        expect(@analytics).to have_logged_event(
          :passkey_sign_in_submitted,
          success: false,
          error_details: { credential_id: { not_found: true } },
        )
      end
    end

    context 'when the assertion was signed for a different challenge' do
      let(:session_challenge) { passkey_challenge.reverse }

      it 'does not sign the user in' do
        expect(response).to redirect_to(new_user_session_url)
        expect(flash[:error]).to eq(t('errors.sign_in.passkey.general'))
        expect(controller.current_user).to be_nil
      end

      it 'does not allow the challenge to be used again' do
        response

        expect(controller.session[:passkey_sign_in_challenge]).to be_nil
      end
    end

    context 'when the session has no challenge' do
      let(:session_challenge) { nil }

      it 'does not sign the user in' do
        expect(response).to redirect_to(new_user_session_url)
        expect(controller.current_user).to be_nil
      end
    end

    context 'when the browser reported an error' do
      let(:params) { { webauthn_error: 'SecurityError' } }

      it 'does not sign the user in' do
        expect(response).to redirect_to(new_user_session_url)
        expect(flash[:error]).to eq(t('errors.sign_in.passkey.general'))
        expect(controller.current_user).to be_nil
        expect(@analytics).to have_logged_event(
          :passkey_sign_in_submitted,
          success: false,
          frontend_error: 'SecurityError',
        )
      end
    end

    context 'when the parameters are not strings' do
      let(:params) { passkey.assertion.merge(credential_id: { nested: 'value' }) }

      it 'does not sign the user in' do
        expect(response).to redirect_to(new_user_session_url)
        expect(controller.current_user).to be_nil
      end
    end
  end
end
