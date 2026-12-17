require 'rails_helper'

# The document step, done by a native app that is itself the signed-in client:
# the step names a capture session, the app sends a passport chip read for it,
# and the described pages carry on from the Social Security number.
RSpec.describe 'native app journey with a passport chip' do
  include NativeAppClientHelper
  include PassportChipHelper

  let(:password) { 'salty pickles are great 123' }
  let(:user) { create(:user, :fully_registered, :with_authentication_app, password:) }
  let(:country_key) { OpenSSL::PKey::EC.generate('prime256v1') }
  let(:country_certificate) do
    passport_certificate(subject: '/C=UT/CN=Utopia CSCA', key: country_key)
  end
  let(:signer_key) { OpenSSL::PKey::EC.generate('prime256v1') }
  let(:signer_certificate) do
    passport_certificate(
      subject: '/C=UT/CN=Utopia Document Signer',
      key: signer_key,
      issuer_key: country_key,
      issuer: country_certificate,
    )
  end
  let(:chip_data_groups) do
    { 1 => passport_data_group_1, 14 => passport_data_group_14_with_chip_authentication }
  end
  let(:sod) do
    passport_security_object(data_groups: chip_data_groups, signer_key:, signer_certificate:)
  end
  let(:attested) { true }

  before do
    allow(IdentityConfig.store).to receive_messages(
      native_app_page_json_enabled: true,
      native_app_document_step_enabled: true,
      native_app_attestation_enabled: true,
      passport_chip_in_app_enabled: true,
      doc_auth_passports_enabled: true,
      doc_auth_passports_percent: 100,
      passport_chip_csca_certificates: [country_certificate.to_pem],
    )
    allow_any_instance_of(Idv::PassportChipReadsController).to receive(:app_attested?)
      .and_return(attested)
    allow(DocAuth::Dos::Requests::MrzRequest).to receive(:new).and_return(
      instance_double(
        DocAuth::Dos::Requests::MrzRequest,
        fetch: DocAuth::Response.new(success: true, extra: { vendor_name: 'DoS' }),
      ),
    )
    stub_request(:get, IdentityConfig.store.dos_passport_composite_healthcheck_endpoint)
      .to_return_json({ status: 200, body: { status: 'UP' } })
    user.phone_configurations.destroy_all

    app_open('/')
    app_submit(
      app_form(containing: { type: 'password' }),
      { { type: 'email' } => user.email, { type: 'password' } => password },
    )
    code = ROTP::TOTP.new(
      user.auth_app_configurations.first.otp_secret_key,
      interval: IdentityConfig.store.totp_code_interval,
    ).now
    app_submit(app_form(containing: { mask: 'code' }), { { mask: 'code' } => code })
    app_open('/verify')
    app_submit(app_page['forms'].first)
    app_submit(app_form(containing: { type: 'checkbox' }), { { type: 'checkbox' } => true })
  end

  def send_chip_read(capture)
    get '/api/verify/passport_chip', params: { 'document-capture-session' => capture['session'] }
    expect(response).to have_http_status(:ok), -> { response.body }
    post '/api/verify/passport_chip',
         params: {
           document_capture_session_uuid: capture['session'],
           nonce: response.parsed_body['nonce'],
           sod: Base64.strict_encode64(sod),
           data_groups: chip_data_groups.to_h do |number, contents|
             [number.to_s, Base64.strict_encode64(contents)]
           end,
           device: { access: 'PACE', clone_checks: [{ method: 'Chip Authentication', ok: true }] },
         },
         as: :json
  end

  it 'takes the chip read for the named capture session and carries on to the next steps' do
    capture = app_page['capture']
    expect(capture).to include('next' => '/verify/link_sent')

    send_chip_read(capture)
    expect(response.parsed_body).to eq('verified' => true)

    app_open(capture['next'])
    app_submit(app_page['forms'].first)

    expect(app_page['screen']).to eq('idv_ssn')
    app_submit(app_form(containing: { mask: 'ssn' }), { { mask: 'ssn' } => '900-66-1234' })

    expect(app_page).to include('screen' => 'idv_address', 'script' => false)
    address = app_form(containing: { mask: 'zip' })
    app_submit(
      address,
      { 'Address line 1' => '1 Main St',
        'City' => 'Helena',
        { type: 'select' } => 'MT',
        { mask: 'zip' } => '59601' },
    )
    facts = app_page['body'].select { |block| block['type'] == 'facts' }.flat_map do |block|
      block['facts'].map { |fact| fact['value'] }
    end
    expect(app_page['screen']).to eq('idv_verify_info')
    expect(facts).to include('ANNA', 'ERIKSSON')
  end

  context 'when the read does not come from an attested app' do
    let(:attested) { false }

    it 'is refused, and the described steps do not move on' do
      capture = app_page['capture']

      send_chip_read(capture)
      expect(response).not_to have_http_status(:ok)

      app_open(capture['next'])
      app_submit(app_page['forms'].first)
      expect(app_page['screen']).to eq('idv_document_waiting')
    end
  end
end
