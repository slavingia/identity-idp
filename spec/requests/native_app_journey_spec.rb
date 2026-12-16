require 'rails_helper'

# A native app that knows three addresses and no field names: `/` to sign in,
# `/sign_up/enter_email` to create an account and `/verify` to verify an
# identity. Everything else it does here comes from the page descriptions,
# the redirects and the links, so a failure means a step can no longer be
# drawn or answered from its description alone.
RSpec.describe 'native app journey' do
  include NativeAppClientHelper
  include AppAttestationHelper
  include WebAuthnHelper

  let(:password) { 'salty pickles are great 123' }
  let(:email) { 'new-person@example.com' }
  let(:app_id) { 'ABCDE12345.gov.login.app' }
  let(:attestation_key) { OpenSSL::PKey::EC.generate('prime256v1') }

  before do
    allow(IdentityConfig.store).to receive_messages(
      native_app_page_json_enabled: true,
      native_app_document_step_enabled: true,
      native_app_attestation_enabled: true,
      native_app_attestation_satisfies_recaptcha: true,
      native_app_ios_app_ids: [app_id],
    )
    allow(AppAttestation::AppleVerifier).to receive(:root_certificates)
      .and_return([attestation_root.last])
    allow(PwnedPasswords::LookupPassword).to receive(:call).and_return(false)
  end

  # Every page a journey passed through could be drawn from its description.
  # Photographing an ID in the browser is the one page that could not, and an
  # app does that step itself.
  after do
    expect(app_pages_seen.compact.except('/verify/document_capture')).to be_empty
  end

  def attested
    counter = 0
    ->(method, path, body) do
      get '/api/internal/app_attestation/challenge'
      client_data = {
        challenge: response.parsed_body['challenge'],
        method:,
        path: path.sub(%r{\Ahttps?://[^/]+}, '').split('?').first,
        body_sha256: OpenSSL::Digest::SHA256.hexdigest(body),
        iat: Time.zone.now.to_i,
      }.to_json
      payload = {
        platform: 'ios',
        key_id: apple_key_id(attestation_key),
        client_data: Base64.urlsafe_encode64(client_data, padding: false),
        assertion: apple_assertion(
          key: attestation_key, app_id:, client_data:, counter: counter += 1,
        ),
        attestation: apple_attestation(key: attestation_key, app_id:, client_data:),
      }
      encoded = Base64.urlsafe_encode64(payload.to_json, padding: false)
      { 'X-Login-App-Attestation' => "v1.#{encoded}" }
    end
  end

  def totp_code(secret)
    ROTP::TOTP.new(secret, interval: IdentityConfig.store.totp_code_interval).now
  end

  def confirmation_link
    link = ActionMailer::Base.deliveries.last.html_part.body.to_s[
      /href="([^"]*confirmation_token[^"]*)"/, 1
    ]
    URI.parse(CGI.unescapeHTML(link))
  end

  def enter_email(headers: {})
    app_open('/sign_up/enter_email')
    app_submit(
      app_form(containing: { type: 'email' }),
      { { type: 'email' } => email, 'Rules of Use' => true },
      headers:,
    )
  end

  def verify_phone_and_enter_password
    app_submit(app_form(containing: { type: 'tel' }), { { type: 'tel' } => '+1 202-555-1212' })
    app_screens_until('idv_phone_code', limit: 3) { |page| app_open(page['path']) }

    expect(app_page['screen']).to eq('idv_phone_code')
    app_submit(
      app_form(containing: { mask: 'code' }),
      { { mask: 'code' } => Telephony::Test::Message.messages.last.otp },
    )

    expect(app_page['screen']).to eq('idv_enter_password')
    app_submit(app_form(containing: { type: 'password' }), { { type: 'password' } => password })
  end

  def sign_in(user, headers: {})
    app_open('/')
    app_submit(
      app_form(containing: { type: 'password' }),
      { { type: 'email' } => user.email, { type: 'password' } => password },
      headers:,
    )
  end

  describe 'creating an account from nothing' do
    before do
      allow(FeatureManagement).to receive(:account_creation_recaptcha_enabled?).and_return(true)
      allow(IdentityConfig.store).to receive_messages(
        recaptcha_mock_validator: false,
        account_creation_recaptcha_score_threshold: 0.5,
      )
    end

    it 'turns away an app that is not attested, having no reCAPTCHA token to give' do
      enter_email

      expect(app_page['screen']).to eq('blocked')
      expect(User.find_with_email(email)).to be_nil
    end

    it 'takes an attested app from an email address to a signed-in account' do
      enter_email(headers: attested)

      expect(app_attestation_result).to eq('verified')
      expect(app_page['screen']).to eq('verify_email')
      expect(app_body_text).to include(email)

      link = confirmation_link
      expect(NativeAppAssociationPresenter::APP_LINK_PATHS).to include(link.path)
      app_open(link.request_uri)

      expect(app_page['screen']).to eq('enter_password')
      password_fields = app_form(containing: { type: 'password' })['fields']
        .select { |field| field['type'] == 'password' }
      expect(password_fields.map { |field| field['label'] })
        .to eq(['Password', 'Confirm password'])
      expect(password_fields).to all(include('autocomplete' => 'new-password', 'required' => true))
      app_submit(
        app_form(containing: { type: 'password' }),
        { 'Password' => password, 'Confirm password' => password },
      )

      expect(app_page['screen']).to eq('methods_setup')
      choices = app_form(containing: { type: 'checkbox' })['fields']
        .select { |field| field['type'] == 'checkbox' }
      expect(choices).to all(include('label', 'hint', 'group'))
      app_submit(
        app_form(containing: { type: 'checkbox' }),
        { 'Authentication app' => true, 'Text or voice message' => true, 'Backup codes' => true },
      )

      expect(app_page['screen']).to eq('totp_setup')
      code_field = app_form(containing: { mask: 'code' })['fields']
        .find { |field| field['mask'] == 'code' }
      expect(code_field).to include(
        'input_mode' => 'numeric', 'max_length' => 6, 'autocomplete' => 'one-time-code',
      )
      app_submit(
        app_form(containing: { mask: 'code' }),
        { { mask: 'code' } => totp_code(app_page['data']['totp_secret']),
          'nickname' => 'My app' },
      )

      expect(app_page['screen']).to eq('phone_setup')
      country = app_form(containing: { type: 'tel' })['fields']
        .find { |field| field['type'] == 'select' }
      expect(country['options']).to include('value' => 'US', 'label' => 'United States +1')
      app_submit(app_form(containing: { type: 'tel' }), { { type: 'tel' } => '+1 202-555-1212' })

      expect(app_page['screen']).to eq('sms')
      app_submit(
        app_form(containing: { mask: 'code' }),
        { { mask: 'code' } => Telephony::Test::Message.messages.last.otp },
      )

      expect(app_page['screen']).to eq('backup_codes')
      screens = app_screens_until('account') do |page|
        app_submit(page['forms'].find { |form| form['submits'].any? })
      end

      expect(screens.last).to eq('account')
      expect(app_page['data']).to include('email' => email, 'identity_verified' => false)
      user = User.find_with_email(email)
      expect(user.auth_app_configurations.count).to eq(1)
      expect(user.phone_configurations.count).to eq(1)
      expect(user.backup_code_configurations.count).to be > 0
    end
  end

  describe 'an answer the server does not accept' do
    it 'is described on the same page, against the field it is about' do
      enter_email
      app_open(confirmation_link.request_uri)
      app_submit(
        app_form(containing: { type: 'password' }),
        { 'Password' => 'short', 'Confirm password' => 'short' },
      )

      expect(app_page['screen']).to eq('enter_password')
      field = app_form(containing: { type: 'password' })['fields']
        .find { |candidate| candidate['label'] == 'Password' }
      expect(field['error']).to be_present
      expect(app_page['errors']).to include(field['error'])
    end
  end

  describe 'signing in' do
    it 'signs in with an authentication app, and signs out' do
      user = create(:user, :fully_registered, :with_authentication_app, password:)
      user.phone_configurations.destroy_all
      sign_in(user)

      expect(app_page['screen']).to eq('totp')
      app_submit(
        app_form(containing: { mask: 'code' }),
        { { mask: 'code' } => totp_code(user.auth_app_configurations.first.otp_secret_key) },
      )

      expect(app_page['screen']).to eq('account')
      expect(app_page['data']).to include('email' => user.email, 'session_expires_in' => 900)

      get '/api/internal/sessions', headers: NativeAppClientHelper::APP_HEADERS
      expect(response.parsed_body).to include('live' => true)
      expect(Time.zone.parse(response.parsed_body['timeout'])).to be > Time.zone.now

      delete '/logout', headers: NativeAppClientHelper::APP_HEADERS
      app_open('/account')
      expect(app_page['screen']).to eq('sign_in')
    end

    it 'signs in with a code sent to a phone' do
      user = create(:user, :fully_registered, password:)
      sign_in(user)

      expect(app_page['screen']).to eq('sms')
      app_submit(
        app_form(containing: { mask: 'code' }),
        { { mask: 'code' } => Telephony::Test::Message.messages.last.otp },
      )

      expect(app_page['screen']).to eq('account')
    end

    it 'signs in with a backup code' do
      user = create(:user, password:)
      codes = BackupCodeGenerator.new(user).delete_and_regenerate
      sign_in(user)

      expect(app_page['screen']).to eq('backup_code')
      app_submit(
        app_form(containing: { type: 'text' }),
        { { type: 'text' } => codes.first },
      )
      screens = app_screens_until('account') do |page|
        app_submit(page['forms'].find { |form| form['submits'].any? })
      end

      expect(screens.last).to eq('account')
    end

    it 'signs in with a passkey, from the options the page gives for the phone' do
      allow(WebauthnVerificationForm).to receive(:domain_name).and_return('localhost:3000')
      mock_webauthn_verification_challenge
      user = create(:user, password:)
      create(
        :webauthn_configuration,
        user:,
        credential_id:,
        credential_public_key:,
        platform_authenticator: true,
        transports: ['internal'],
      )
      sign_in(user)

      expect(app_page['screen']).to eq('options')
      app_submit(app_form(containing: 'Face or touch unlock'), { 'Face or touch unlock' => true })

      expect(app_page).to include('screen' => 'webauthn', 'script' => false)
      options = app_page['webauthn']
      expect(options).to include(
        'kind' => 'get',
        'challenge' => Base64.urlsafe_encode64(webauthn_challenge.pack('C*'), padding: false),
        'rp_id' => 'www.example.com',
        'allow' => [Base64.urlsafe_encode64(Base64.decode64(credential_id), padding: false)],
      )

      form = app_page['forms'][options['form']]
      expect(form['action']).to eq('/login/two_factor/webauthn')
      expect(options['fields'].keys)
        .to eq(%w[credential_id authenticator_data client_data_json signature])
      expect(form['fields'].map { |field| field['name'] }).to include(*options['fields'].values)
      answer = {
        'credential_id' => credential_id,
        'authenticator_data' => authenticator_data,
        'client_data_json' => verification_client_data_json,
        'signature' => signature,
      }
      form['fields'].each { |field| field['value'] = answer.fetch(field['name'], field['value']) }
      app_submit(form)

      expect(app_page['screen']).to eq('account')
    end

    it 'says what was wrong with a password, on the sign-in page again' do
      user = create(:user, :fully_registered, password:)
      app_open('/')
      app_submit(
        app_form(containing: { type: 'password' }),
        { { type: 'email' } => user.email, { type: 'password' } => 'not the password' },
      )

      expect(app_page).to include('screen' => 'sign_in', 'path' => '/')
      expect(app_page['alert']).to be_present
    end
  end

  describe 'verifying an identity' do
    let(:user) { create(:user, :fully_registered, :with_authentication_app, password:) }

    before do
      user.phone_configurations.destroy_all
      sign_in(user)
      app_submit(
        app_form(containing: { mask: 'code' }),
        { { mask: 'code' } => totp_code(user.auth_app_configurations.first.otp_secret_key) },
      )
      expect(app_page['screen']).to eq('account'), -> { app_page.slice('screen', 'alert').to_s }
    end

    def reach_document_step
      app_open('/verify')
      expect(app_page['screen']).to eq('idv_welcome')
      app_submit(app_page['forms'].first)

      expect(app_page).to include('screen' => 'idv_agreement')
      expect(app_page['step']).to eq('current' => 1, 'total' => 5, 'label' => 'Getting started')
      app_submit(app_form(containing: { type: 'checkbox' }), { { type: 'checkbox' } => true })
    end

    def submit_document_natively(capture)
      pii = Pii::StateId.new(**Idp::Constants::MOCK_IDV_APPLICANT.slice(*Pii::StateId.members))
      DocumentCaptureSession.find_by(uuid: capture['session']).store_result_from_response(
        DocAuth::Response.new(success: true, pii_from_doc: pii), attempt: 1
      )
    end

    it 'goes from the agreement to a personal key, with the document step left to the app' do
      reach_document_step

      expect(app_page['screen']).to eq('idv_document')
      capture = app_page['capture']
      expect(capture).to eq(
        'session' => DocumentCaptureSession.find_by(user_id: user.id).uuid,
        'next' => '/verify/link_sent',
      )
      expect(DocumentCaptureSession.find_by(uuid: capture['session']).expired?).to eq(false)

      app_open(capture['next'])
      app_submit(app_page['forms'].first)
      expect(app_page['screen']).to eq('idv_document_waiting')
      expect(app_page['alert']).to be_present

      submit_document_natively(capture)
      app_submit(app_page['forms'].first)

      expect(app_page).to include('screen' => 'idv_ssn', 'path' => '/verify/ssn')
      expect(app_page['step']).to include('current' => 3)
      ssn = app_form(containing: { mask: 'ssn' })['fields'].find { |field| field['mask'] == 'ssn' }
      expect(ssn).to include(
        'label' => 'Social Security number',
        'hint' => 'Example: 123-45-6789',
        'max_length' => 11,
        'required' => true,
      )
      app_submit(app_form(containing: { mask: 'ssn' }), { { mask: 'ssn' } => '900-66-1234' })

      expect(app_page['screen']).to eq('idv_verify_info')
      facts = app_page['body'].select { |block| block['type'] == 'facts' }.flat_map do |block|
        block['facts']
      end
      expect(facts).to include('label' => 'First name:', 'value' => 'FAKEY')
      app_submit(app_form(action: '/verify/verify_info'))
      app_screens_until('idv_phone', limit: 3) { |page| app_open(page['path']) }

      expect(app_page['screen']).to eq('idv_phone')
      expect(app_link('by mail')).to include('href' => '/verify/by_mail/request_letter')
      delivery = app_form(containing: { type: 'tel' })['fields']
        .select { |field| field['type'] == 'radio' }
      expect(delivery.map { |field| field['label'] }).to eq(['Text message (SMS)', 'Phone call'])
      verify_phone_and_enter_password

      expect(app_page['screen']).to eq('idv_personal_key')
      key = app_page['body'].find { |block| block['type'] == 'code' }
      expect(key['text'].delete('-').length).to eq(16)
      app_submit(
        app_form(containing: { type: 'checkbox' }), { { type: 'checkbox' } => true }
      )

      expect(user.reload.identity_verified?).to eq(true)
      app_open('/account')
      expect(app_page['data']).to include('identity_verified' => true)
    end

    it 'does not go past the document step until the capture session has a result' do
      reach_document_step
      capture = app_page['capture']

      app_open('/verify/ssn')
      expect(app_page['screen']).not_to eq('idv_ssn')

      app_open(capture['next'])
      app_submit(app_page['forms'].first)
      expect(app_page['screen']).to eq('idv_document_waiting')
    end

    it 'names no capture session unless the document step is turned on' do
      allow(IdentityConfig.store).to receive(:native_app_document_step_enabled).and_return(false)
      reach_document_step

      expect(app_page).to include('screen' => 'idv_document', 'capture' => nil)
    end

    it 'marks the page that needs a camera in a browser as one it cannot describe' do
      allow(IdentityConfig.store).to receive(:native_app_document_step_enabled).and_return(false)
      reach_document_step
      app_submit(app_form(button: 'Upload photos'))
      app_screens_until('idv_document_capture', limit: 3) do |page|
        app_submit(
          page['forms'].find { |form| form['fields'].any? { |f| f['type'] == 'radio' } },
          { 'license' => true },
        )
      end

      expect(app_page).to include('screen' => 'idv_document_capture', 'script' => true)
    end
  end

  describe 'adding a passkey when the app is the signed-in client' do
    let(:user) { create(:user, :fully_registered, :with_authentication_app, password:) }

    before do
      allow(WebauthnSetupForm).to receive(:domain_name).and_return('localhost:3000')
      mock_webauthn_setup_challenge
      user.phone_configurations.destroy_all
      sign_in(user)
      app_submit(
        app_form(containing: { mask: 'code' }),
        { { mask: 'code' } => totp_code(user.auth_app_configurations.first.otp_secret_key) },
      )
      expect(app_page['screen']).to eq('account'), -> { app_page.slice('screen', 'alert').to_s }
    end

    it 'gives the app the options for the phone, and adds the passkey from the same form' do
      app_open('/webauthn_setup?platform=true')

      expect(app_page).to include('screen' => 'webauthn_setup', 'script' => false)
      options = app_page['webauthn']
      expect(options).to include(
        'kind' => 'create',
        'challenge' => Base64.urlsafe_encode64(webauthn_challenge.pack('C*'), padding: false),
        'rp_id' => 'www.example.com',
        'exclude' => [],
        'platform' => true,
        'user' => {
          'id' => Base64.urlsafe_encode64([user.id].pack('Q<'), padding: false),
          'name' => user.email,
        },
      )

      form = app_page['forms'][options['form']]
      expect(form['action']).to start_with('/webauthn_setup')
      expect(options['fields']).to include(
        'credential_id' => 'webauthn_id',
        'attestation_object' => 'attestation_object',
        'client_data_json' => 'client_data_json',
      )
      expect(form['fields'].map { |field| field['name'] }).to include(*options['fields'].values)
      answer = {
        'webauthn_id' => webauthn_id,
        'attestation_object' => platform_auth_attestation_object,
        'client_data_json' => setup_client_data_json,
        'transports' => 'internal,hybrid',
        'authenticator_data_value' => '65',
        'name' => 'My phone',
      }
      form['fields'].each { |field| field['value'] = answer.fetch(field['name'], field['value']) }
      app_submit(form)

      expect(user.reload.webauthn_configurations.platform_authenticators.count).to eq(1)
    end

    it 'asks for a second factor again once the last one is no longer recent' do
      travel_to(800.seconds.from_now) { app_open('/account') }
      travel_to((IdentityConfig.store.reauthn_window + 60).seconds.from_now) do
        app_open('/webauthn_setup?platform=true')

        expect(app_page['screen']).not_to eq('webauthn_setup')
        expect(app_page['path']).to start_with('/login/two_factor')
      end
    end
  end

  describe 'verifying at a post office' do
    let(:user) { create(:user, :fully_registered, :with_authentication_app, password:) }

    before do
      allow(IdentityConfig.store).to receive_messages(
        in_person_proofing_enabled: true,
        in_person_proofing_opt_in_enabled: true,
      )
      allow(Idv::InPersonConfig).to receive(:enabled_for_issuer?).and_return(true)
      user.phone_configurations.destroy_all
      sign_in(user)
      app_submit(
        app_form(containing: { mask: 'code' }),
        { { mask: 'code' } => totp_code(user.auth_app_configurations.first.otp_secret_key) },
      )
      expect(app_page['screen']).to eq('account'), -> { app_page.slice('screen', 'alert').to_s }
    end

    it 'searches, chooses a post office and fills in the steps from their descriptions' do
      app_open('/verify')
      app_submit(app_page['forms'].first)
      app_submit(app_form(containing: { type: 'checkbox' }), { { type: 'checkbox' } => true })
      app_submit(app_form(button: 'Continue in person'))

      expect(app_page).to include(
        'screen' => 'idv_in_person_location', 'path' => '/verify/in_person/usps_locations',
        'script' => false
      )
      form = app_form(containing: { type: 'lookup' })
      field = form['fields'].find { |candidate| candidate['type'] == 'lookup' }
      expect(field).to include('label' => be_present, 'hint' => be_present)
      lookup = field['lookup']
      csrf = { 'X-CSRF-Token' => app_page['csrf_token'], 'X-Login-App' => '1' }

      post lookup['path'], params: { lookup['param'] => 'Helena' }, headers: csrf, as: :json
      expect(response.parsed_body).to include('results' => [], 'message' => field['hint'])

      post lookup['path'], params: { lookup['param'] => '1 Main St, Helena, MT 59601' },
                           headers: csrf, as: :json
      location = response.parsed_body['results'].first
      expect(location.keys).to contain_exactly('value', 'label', 'hint')

      app_submit(form, { { type: 'lookup' } => location['value'] })
      expect(user.establishing_in_person_enrollment.selected_location_details).to include(
        'name' => location['label'],
        'formatted_city_state_zip' => 'MILWAUKEE, WI, 53202-9998',
      )

      expect(app_page).to include('screen' => 'idv_in_person_state_id', 'script' => false)
      form = app_form(containing: 'First name')
      dates = form['fields'].select { |field| %w[month day year].include?(field['mask']) }
      expect(dates.map { |field| field['mask'] }).to eq(%w[month day year month day year])
      expect(form['fields'].map { |field| field['mask'] }).not_to include('date')
      answers = {
        'First name' => 'Fakey',
        'Last name' => 'McFakerson',
        'Issuing state' => 'MT',
        'ID number' => 'D1234567890123',
        'State Driver' => true,
        { name: 'identity_doc[identity_doc_address_state]' } => 'MT',
        'Address line 1' => '1 Fake Rd',
        'City' => 'Great Falls',
        { mask: 'zip' } => '59010',
        'Yes, I live at the address' => true,
      }
      form['fields'].each do |field|
        next if dates.exclude?(field)
        field['value'] = { 'month' => '10', 'day' => '6' }.fetch(
          field['mask'], field['name'].include?('expiration') ? '2099' : '1938'
        )
      end
      app_submit(form, answers)

      expect(app_page).to include('screen' => 'idv_ssn', 'path' => '/verify/in_person/ssn')
      app_submit(app_form(containing: { mask: 'ssn' }), { { mask: 'ssn' } => '900-66-1234' })

      expect(app_page['screen']).to eq('idv_verify_info')
      app_submit(app_form(action: '/verify/in_person/verify_info'))
      app_screens_until('idv_phone', limit: 3) { |page| app_open(page['path']) }
      verify_phone_and_enter_password

      expect(app_page['screen']).to eq('idv_personal_key')
      app_submit(app_form(containing: { type: 'checkbox' }), { { type: 'checkbox' } => true })

      expect(app_page).to include('screen' => 'idv_in_person_ready', 'script' => false)
      enrollment = user.reload.pending_in_person_enrollment
      expect(app_page['data']['in_person']).to include(
        'enrollment_code' => enrollment.enrollment_code,
        'barcode_format' => 'code128',
        'location' => hash_including('name' => location['label']),
      )
      expect(app_page['data']['pending']).to eq('in_person')
      expect(app_page['body']).to include(
        hash_including(
          'type' => 'barcode', 'format' => 'code128', 'value' => enrollment.enrollment_code,
        ),
      )
      expect(app_body_text).to include(location['label'])
    end
  end

  describe 'verifying by mail' do
    let(:user) { create(:user, :fully_registered, :with_authentication_app, password:) }
    let(:letter_code) { 'ABCDE12345' }

    before do
      allow_any_instance_of(GpoConfirmationMaker).to receive(:generate_otp)
        .and_return(letter_code)
      user.phone_configurations.destroy_all
      sign_in(user)
      app_submit(
        app_form(containing: { mask: 'code' }),
        { { mask: 'code' } => totp_code(user.auth_app_configurations.first.otp_secret_key) },
      )
      expect(app_page['screen']).to eq('account'), -> { app_page.slice('screen', 'alert').to_s }
    end

    it 'asks for a letter from the phone step, and takes the code from it' do
      app_open('/verify')
      app_submit(app_page['forms'].first)
      app_submit(app_form(containing: { type: 'checkbox' }), { { type: 'checkbox' } => true })
      capture = app_page['capture']
      pii = Pii::StateId.new(**Idp::Constants::MOCK_IDV_APPLICANT.slice(*Pii::StateId.members))
      DocumentCaptureSession.find_by(uuid: capture['session']).store_result_from_response(
        DocAuth::Response.new(success: true, pii_from_doc: pii), attempt: 1
      )
      app_open(capture['next'])
      app_submit(app_page['forms'].first)
      app_submit(app_form(containing: { mask: 'ssn' }), { { mask: 'ssn' } => '900-66-1234' })
      app_submit(app_form(action: '/verify/verify_info'))
      app_screens_until('idv_phone', limit: 3) { |page| app_open(page['path']) }

      app_open(app_link('by mail')['href'])
      expect(app_page).to include('screen' => 'idv_request_letter', 'script' => false)
      app_submit(app_page['forms'].find { |form| form['submits'].any? })

      expect(app_page['screen']).to eq('idv_enter_password')
      app_submit(app_form(containing: { type: 'password' }), { { type: 'password' } => password })

      expect(app_page).to include('screen' => 'idv_letter_sent', 'script' => false)
      expect(user.reload.gpo_verification_pending_profile).to be_present

      app_open('/verify/by_mail/enter_code')
      expect(app_page).to include('screen' => 'idv_enter_letter_code', 'script' => false)
      expect(app_page['data']['pending']).to eq('letter')
      form = app_form(containing: { type: 'text' })
      app_submit(form, { { type: 'text' } => 'WRONGCODE1' })
      expect(app_page['screen']).to eq('idv_enter_letter_code')
      expect(app_page['errors'] + [app_page['alert']].compact).to be_present

      app_submit(app_form(containing: { type: 'text' }), { { type: 'text' } => letter_code })
      screens = app_screens_until('account', limit: 4) do |page|
        form = page['forms'].find { |candidate| candidate['submits'].any? }
        checkbox = form['fields'].any? { |field| field['type'] == 'checkbox' }
        app_submit(form, checkbox ? { { type: 'checkbox' } => true } : {})
      end

      expect(user.reload.identity_verified?).to eq(true)
      expect(screens).to include('idv_personal_key')
    end
  end

  describe 'the account' do
    let(:user) { create(:user, :fully_registered, :with_authentication_app, password:) }

    before do
      user.phone_configurations.destroy_all
      sign_in(user)
      app_submit(
        app_form(containing: { mask: 'code' }),
        { { mask: 'code' } => totp_code(user.auth_app_configurations.first.otp_secret_key) },
      )
      expect(app_page['screen']).to eq('account'), -> { app_page.slice('screen', 'alert').to_s }
    end

    it 'lists the ways to sign in, and removes one from a form on its own page' do
      create(:backup_code_configuration, user:)
      configuration = user.auth_app_configurations.first
      app_open('/account/two_factor_authentication')

      expect(app_page).to include('screen' => 'methods', 'script' => false)
      expect(app_page['data']['authenticators']).to contain_exactly(
        hash_including('name' => configuration.name, 'remove' => be_present),
      )

      manage = app_page['links'].find { |link| link['text'] == 'Manage' }
      expect(manage['label']).to include(configuration.name)
      app_open(manage['href'])
      form = app_page['forms'].find { |candidate| candidate['method'] == 'delete' }
      expect(form['submits']).to match([{ 'label' => start_with('Delete'), 'primary' => false }])
      app_submit(form)

      expect(user.reload.auth_app_configurations).to be_empty
      expect(app_page['screen']).to eq('account')
    end

    it 'reaches the sign-in methods and deletion from the account page, and signs out' do
      app_open('/account')

      hrefs = app_page['links'].map { |link| URI(link['href']).path }
      expect(hrefs).to include('/account/two_factor_authentication', '/account/delete')
      form = app_page['forms'].find { |candidate| candidate['id'] == 'sign_out' }
      expect(form['submits']).to eq([{ 'label' => t('links.sign_out'), 'primary' => false }])
      app_submit(form, button: t('links.sign_out'))

      expect(app_page['screen']).to eq('sign_in')
      expect(app_page['forms'].map { |candidate| candidate['id'] }).not_to include('sign_out')
    end

    it 'gives the address that opens an authentication app on the phone' do
      app_open('/authenticator_setup')

      link = app_page['links'].find { |candidate| candidate['href'].start_with?('otpauth://') }
      expect(link).to include('external' => true)
      expect(link['href']).to include("secret=#{app_page['data']['totp_secret']}")
    end

    it 'does not offer a government employee ID, and says where to use one' do
      delete '/logout', headers: { 'X-Login-App' => '1' }
      app_open('/')

      expect(app_page['links'].map { |link| link['href'] }.grep(/piv_cac/)).to be_empty
      expect(app_body_text).to include(t('account.login.piv_cac_on_website'))
    end

    it 'deletes the account, after asking for the password' do
      app_open('/account/delete')

      expect(app_page).to include('screen' => 'delete_account', 'script' => false)
      app_submit(app_form(containing: { type: 'password' }), { { type: 'password' } => password })

      expect(User.find_by(id: user.id)).to be_nil
      expect(app_page['screen']).to eq('sign_in')
    end
  end
end
