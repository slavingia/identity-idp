require 'rails_helper'

# Signing in with a passkey (face or touch unlock) from the sign-in page, without an email address
# or password.
#
# The browser's WebAuthn API is replaced with a software authenticator, since a headless browser
# has no biometric hardware. Everything else is real: the page's JavaScript requests the passkey and
# submits the result, and the server verifies the signature over the challenge from the session.
RSpec.feature 'passkey sign in' do
  include PasskeyHelper

  let(:feature_enabled) { true }
  let(:user) { create(:user, :fully_registered) }
  let(:passkey) { create_passkey(user:) }

  before do
    allow(FeatureManagement).to receive(:passkey_sign_in_enabled?).and_return(feature_enabled)
    mock_passkey_sign_in_challenge
  end

  def passkey_button
    find('.passkey-sign-in__button')
  end

  context 'with javascript enabled', :js do
    it 'signs the user in without an email address, password, or second authentication step' do
      visit new_user_session_path
      mock_browser_passkey(passkey.assertion)
      passkey_button.click

      expect(page).to have_current_path(account_path, wait: 5)
    end

    it 'offers passkeys through autofill on the email field' do
      visit new_user_session_path

      expect(page).to have_css('input[autocomplete="username webauthn"]')
    end

    it 'signs the user in when the passkey is chosen from autofill' do
      visit new_user_session_path
      # Re-connecting the element starts a new autofill request against the software authenticator,
      # which resolves as though the user picked their passkey from the autofill suggestions.
      mock_browser_passkey(passkey.assertion)
      page.execute_script(<<~JS)
        window.PublicKeyCredential.isConditionalMediationAvailable = () => Promise.resolve(true);
        const element = document.querySelector('lg-passkey-sign-in');
        const { parentNode, nextSibling } = element;
        element.remove();
        parentNode.insertBefore(element, nextSibling);
      JS

      expect(page).to have_current_path(account_path, wait: 5)
    end

    it 'continues to the partner application the user was signing in to' do
      visit_idp_from_sp_with_ial1(:oidc)
      mock_browser_passkey(passkey.assertion)
      passkey_button.click
      click_agree_and_continue

      expect(oidc_redirect_url).to start_with('http://localhost:7654/auth/result')
    end

    it 'does not sign the user in if the authenticator did not verify the user' do
      visit new_user_session_path
      mock_browser_passkey(passkey.assertion(user_verified: false))
      passkey_button.click

      expect(page).to have_content(t('errors.sign_in.passkey.general'), wait: 5)
      expect(page).to have_current_path(new_user_session_path)
    end

    it 'does not sign the user in with a passkey that was removed from the account' do
      assertion = passkey.assertion
      passkey.webauthn_configuration.destroy!

      visit new_user_session_path
      mock_browser_passkey(assertion)
      passkey_button.click

      expect(page).to have_content(t('errors.sign_in.passkey.not_found'), wait: 5)
      expect(page).to have_current_path(new_user_session_path)
    end

    it 'does not sign the user in with an assertion that has already been used' do
      assertion = passkey.assertion

      visit new_user_session_path
      mock_browser_passkey(assertion)
      passkey_button.click
      expect(page).to have_current_path(account_path, wait: 5)

      # A new sign-in page issues a new challenge, which the replayed assertion was not signed for.
      allow(WebAuthn::Credential).to receive(:options_for_get).and_call_original
      Capybara.reset_session!
      visit new_user_session_path
      mock_browser_passkey(assertion)
      passkey_button.click

      expect(page).to have_content(t('errors.sign_in.passkey.general'), wait: 5)
      expect(page).to have_current_path(new_user_session_path)
    end

    it 'lets the user sign in with their password after dismissing the passkey dialog' do
      visit new_user_session_path
      mock_browser_passkey_dismissed
      passkey_button.click

      expect(page).to have_current_path(new_user_session_path)
      expect(page).not_to have_css('.usa-alert--error')

      fill_in_credentials_and_submit(user.email_addresses.first.email, user.password)

      expect(page).to have_current_path(login_two_factor_path(otp_delivery_preference: :sms))
    end
  end

  context 'with javascript disabled' do
    it 'keeps the passkey button hidden, leaving email and password sign in unchanged' do
      visit new_user_session_path

      expect(page).to have_css('.passkey-sign-in__button[hidden]', visible: :all)

      fill_in_credentials_and_submit(user.email_addresses.first.email, user.password)

      expect(page).to have_current_path(login_two_factor_path(otp_delivery_preference: :sms))
    end
  end

  context 'when the feature is disabled' do
    let(:feature_enabled) { false }

    it 'does not offer passkey sign in' do
      visit new_user_session_path

      expect(page).not_to have_css('lg-passkey-sign-in')
      expect(page).not_to have_css('input[autocomplete~="webauthn"]')
    end
  end
end
