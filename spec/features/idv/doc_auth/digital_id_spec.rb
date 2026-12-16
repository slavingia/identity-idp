require 'rails_helper'

RSpec.feature 'wallet ID step' do
  include DocAuthHelper
  include IdvStepHelper
  include DigitalIdHelper

  let(:reader_key) { OpenSSL::PKey::EC.generate('prime256v1') }
  let(:reader_certificate) do
    digital_id_certificate(subject: '/C=US/CN=Spec Reader', key: reader_key)
  end
  let(:in_app) { false }

  before do
    allow(IdentityConfig.store).to receive_messages(
      doc_auth_passports_enabled: true,
      doc_auth_passports_percent: 100,
      digital_id_enabled: true,
      digital_id_in_app_enabled: in_app,
      native_app_attestation_enabled: true,
      digital_id_trusted_issuers: digital_id_trusted_issuers,
      digital_id_openid4vp_certificate: reader_certificate.to_pem,
      digital_id_openid4vp_private_key: reader_key.to_pem,
    )
    stub_request(:get, IdentityConfig.store.dos_passport_composite_healthcheck_endpoint)
      .to_return_json({ status: 200, body: { status: 'UP' } })

    sign_in_and_2fa_user
    complete_doc_auth_steps_before_hybrid_handoff_step
    complete_hybrid_handoff_step
  end

  it 'returns to the choice of ID from the link for a different way' do
    click_on t('doc_auth.digital_id.choose_link')
    expect(page).to have_current_path(idv_digital_id_path)
    expect(page).to have_content(t('doc_auth.digital_id.heading'))

    click_on t('doc_auth.passport_chip.other_ways')

    expect(page).to have_current_path(idv_choose_id_type_path)
    expect(page).to have_content(t('doc_auth.headings.choose_id_type'))
    expect(page).not_to have_content(t('doc_auth.headings.text_message'))

    click_on t('doc_auth.digital_id.choose_link')
    expect(page).to have_current_path(idv_digital_id_path)
  end

  it 'has no waiting note when only the browser can ask the wallet' do
    click_on t('doc_auth.digital_id.choose_link')

    expect(page).not_to have_content(t('doc_auth.digital_id.waiting_no_polling'))
    expect(page).not_to have_content(t('doc_auth.digital_id.waiting_polling'))
  end

  context 'when the app is offered' do
    let(:in_app) { true }

    it 'says what the page is waiting for' do
      click_on t('doc_auth.digital_id.choose_link')

      note = if FeatureManagement.doc_capture_polling_enabled?
               t('doc_auth.digital_id.waiting_polling')
             else
               t('doc_auth.digital_id.waiting_no_polling')
             end
      expect(page).to have_content(note)
    end
  end
end
