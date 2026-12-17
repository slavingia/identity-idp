require 'rails_helper'

# What a native app that signs in against these routes depends on. A failure
# here means a change would break that app: a field was renamed, a form moved,
# a step redirects somewhere new, or the attestation exchange changed shape.
RSpec.describe 'native app contract' do
  include AppAttestationHelper

  let(:app_headers) { { 'X-Login-App' => '1' } }
  let(:page) { response.parsed_body }
  let(:password) { RequestHelper::VALID_PASSWORD }

  before do
    allow(IdentityConfig.store).to receive(:native_app_page_json_enabled).and_return(true)
  end

  def field_names(form_action)
    form = page['forms'].find { |candidate| candidate['action'] == form_action }
    form['fields'].map { |field| field['name'] }
  end

  describe 'signing in with an authentication app' do
    let(:user) { create(:user, :fully_registered, :with_authentication_app, password:) }

    it 'describes the sign-in form' do
      get new_user_session_path, headers: app_headers

      expect(response.media_type).to eq('application/json')
      expect(page).to include('v' => 2, 'screen' => 'sign_in', 'path' => '/')
      expect(page['csrf_token']).to be_present
      expect(field_names('/')).to include('user[email]', 'user[password]')
    end

    it 'redirects a valid password to the code step and describes it' do
      post new_user_session_path,
           params: { user: { email: user.email, password: } },
           headers: app_headers

      expect(response).to redirect_to(user_two_factor_authentication_url)

      get login_two_factor_authenticator_path, headers: app_headers

      expect(page).to include('screen' => 'totp', 'path' => '/login/two_factor/authenticator')
      expect(field_names('/login/two_factor/authenticator')).to include('code')
    end

    it 'describes the sign-in form again with an alert after a wrong password' do
      post new_user_session_path,
           params: { user: { email: user.email, password: 'wrong' } },
           headers: app_headers

      expect(response.media_type).to eq('application/json')
      expect(page).to include('screen' => 'sign_in')
      expect(page['alert']).to be_present
    end

    it 'redirects a valid code to the account' do
      post new_user_session_path, params: { user: { email: user.email, password: } }
      code = ROTP::TOTP.new(
        user.auth_app_configurations.first.otp_secret_key,
        interval: IdentityConfig.store.totp_code_interval,
      ).now

      post login_two_factor_authenticator_path, params: { code: }, headers: app_headers

      expect(response).to have_http_status(:found)
      expect(response.location).not_to include('/login/two_factor')
    end
  end

  describe 'signing in with a key held by the phone' do
    let(:user) { create(:user, :with_webauthn_platform, password:) }

    it 'describes the challenge and the credentials' do
      post new_user_session_path, params: { user: { email: user.email, password: } }
      get login_two_factor_webauthn_path(platform: true), headers: app_headers

      expect(page).to include('screen' => 'webauthn')
      expect(page['data']['user_challenge']).to be_an(Array)
      expect(page['data']['credentials'].first).to include(
        'id' => user.webauthn_configurations.first.credential_id,
      )
      expect(field_names('/login/two_factor/webauthn')).to include(
        'credential_id',
        'authenticator_data',
        'client_data_json',
        'signature',
        'platform',
      )
    end
  end

  describe 'creating an account' do
    let(:email) { 'new-person@example.com' }
    let(:body) do
      URI.encode_www_form('user[email]' => email, 'user[terms_accepted]' => '1')
    end

    it 'describes the email form' do
      get sign_up_email_path, headers: app_headers

      expect(page).to include('screen' => 'enter_email', 'path' => '/sign_up/enter_email')
      expect(field_names('/sign_up/enter_email')).to include(
        'user[email]',
        'user[terms_accepted]',
      )
    end

    it 'redirects a new address to the check-your-email step' do
      post sign_up_register_path, params: body, headers: app_headers

      expect(response).to redirect_to(sign_up_verify_email_url)
    end

    context 'when account creation checks reCAPTCHA' do
      let(:app_id) { 'ABCDE12345.gov.login.app' }
      let(:key) { OpenSSL::PKey::EC.generate('prime256v1') }

      before do
        allow(FeatureManagement).to receive(:account_creation_recaptcha_enabled?)
          .and_return(true)
        allow(IdentityConfig.store).to receive(:recaptcha_mock_validator).and_return(true)
        allow(IdentityConfig.store).to receive(:account_creation_recaptcha_score_threshold)
          .and_return(0.5)
        allow(IdentityConfig.store).to receive(:native_app_attestation_enabled).and_return(true)
        allow(IdentityConfig.store).to receive(:native_app_attestation_satisfies_recaptcha)
          .and_return(true)
        allow(IdentityConfig.store).to receive(:native_app_ios_app_ids).and_return([app_id])
        allow(AppAttestation::AppleVerifier).to receive(:root_certificates)
          .and_return([attestation_root.last])
      end

      def attestation_header(challenge)
        client_data = {
          challenge:,
          method: 'POST',
          path: '/sign_up/enter_email',
          body_sha256: OpenSSL::Digest::SHA256.hexdigest(body),
          iat: Time.zone.now.to_i,
        }.to_json
        payload = {
          platform: 'ios',
          key_id: apple_key_id(key),
          client_data: Base64.urlsafe_encode64(client_data, padding: false),
          assertion: apple_assertion(key:, app_id:, client_data:, counter: 1),
          attestation: apple_attestation(key:, app_id:, client_data:),
        }
        "v1.#{Base64.urlsafe_encode64(payload.to_json, padding: false)}"
      end

      it 'turns away a request with no reCAPTCHA token and no attestation' do
        post sign_up_register_path, params: body, headers: app_headers

        expect(response).to redirect_to(sign_in_security_check_failed_url)
      end

      it 'accepts a request signed by an attested app in place of the token' do
        get '/api/internal/app_attestation/challenge'

        expect(response.parsed_body['expires_in']).to eq(300)
        expect(response.headers['X-CSRF-Token']).to be_present
        challenge = response.parsed_body['challenge']

        post sign_up_register_path,
             params: body,
             headers: app_headers.merge('X-Login-App-Attestation' => attestation_header(challenge))

        expect(response.headers['X-Login-App-Attestation-Result']).to eq('verified')
        expect(response).to redirect_to(sign_up_verify_email_url)
      end

      it 'does not accept the same challenge twice' do
        get '/api/internal/app_attestation/challenge'
        header = attestation_header(response.parsed_body['challenge'])
        post sign_up_register_path,
             params: body,
             headers: app_headers.merge('X-Login-App-Attestation' => header)

        post sign_up_register_path,
             params: body,
             headers: app_headers.merge('X-Login-App-Attestation' => header)

        expect(response.headers['X-Login-App-Attestation-Result']).to eq('rejected')
        expect(response).to redirect_to(sign_in_security_check_failed_url)
      end
    end
  end

  describe 'reading a passport chip for a capture session started in the browser' do
    let(:document_capture_session) do
      DocumentCaptureSession.create!(user: create(:user), requested_at: Time.zone.now)
    end

    before do
      allow(IdentityConfig.store).to receive(:passport_chip_in_app_enabled).and_return(true)
      allow(IdentityConfig.store).to receive(:native_app_attestation_enabled).and_return(true)
    end

    it 'issues a nonce for a capture session and none for an unknown one' do
      get '/api/verify/passport_chip',
          params: { 'document-capture-session' => document_capture_session.uuid },
          headers: app_headers

      expect(response.parsed_body.keys).to contain_exactly('nonce', 'expires_in', 'app')
      expect(response.parsed_body['app']).to eq('available' => true)

      get '/api/verify/passport_chip', params: { 'document-capture-session' => 'unknown' }

      expect(response).to have_http_status(:not_found)
    end

    it 'refuses a read that carries no app attestation, without a CSRF token' do
      get '/api/verify/passport_chip',
          params: { 'document-capture-session' => document_capture_session.uuid },
          headers: app_headers
      post '/api/verify/passport_chip',
           params: { document_capture_session_uuid: document_capture_session.uuid },
           as: :json

      expect(response).to have_http_status(:unprocessable_entity)
      expect(response.parsed_body).to eq('verified' => false, 'error' => 'attestation')
    end

    it 'shows where to get the app when the link is opened in a browser' do
      get idv_passport_chip_path('document-capture-session' => document_capture_session.uuid)

      expect(response).to have_http_status(:ok)
    end
  end

  describe 'presenting an ID from a wallet for a capture session started in the browser' do
    let(:document_capture_session) do
      DocumentCaptureSession.create!(user: create(:user), requested_at: Time.zone.now)
    end

    before do
      allow(IdentityConfig.store).to receive(:digital_id_in_app_enabled).and_return(true)
      allow(IdentityConfig.store).to receive(:native_app_attestation_enabled).and_return(true)
    end

    it 'issues a nonce and says which formats it can check, none by default' do
      get '/api/verify/digital_id',
          params: { 'document-capture-session' => document_capture_session.uuid },
          headers: app_headers

      expect(response.parsed_body.keys).to contain_exactly('nonce', 'expires_in', 'digital_id')
      expect(response.parsed_body['digital_id']).to eq({})
    end

    it 'refuses a presentation that carries no app attestation, without a CSRF token' do
      post '/api/verify/digital_id',
           params: {
             document_capture_session_uuid: document_capture_session.uuid,
             nonce: 'nonce',
             digital_id: { format: 'apple_identity_document', response: 'AA==' },
           },
           as: :json

      expect(response).to have_http_status(:unprocessable_entity)
      expect(response.parsed_body).to eq('verified' => false, 'error' => 'attestation')
    end

    it 'shows where to get the app when the link is opened in a browser' do
      get idv_digital_id_path('document-capture-session' => document_capture_session.uuid)

      expect(response).to have_http_status(:ok)
    end
  end

  describe 'association files' do
    before do
      allow(IdentityConfig.store).to receive(:native_app_association_enabled).and_return(true)
    end

    it 'serves both files as JSON' do
      get '/.well-known/apple-app-site-association'
      expect(response.parsed_body.keys).to contain_exactly('applinks', 'webcredentials')

      get '/.well-known/assetlinks.json'
      expect(response.parsed_body).to be_an(Array)
    end
  end
end
