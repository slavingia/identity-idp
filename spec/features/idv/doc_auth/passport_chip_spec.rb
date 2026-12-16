require 'rails_helper'

RSpec.feature 'passport chip hand-off step' do
  include DocAuthHelper
  include IdvStepHelper

  before do
    allow(IdentityConfig.store).to receive_messages(
      doc_auth_passports_enabled: true,
      doc_auth_passports_percent: 100,
      passport_chip_in_app_enabled: true,
      native_app_attestation_enabled: true,
      passport_chip_passkey_enabled: true,
    )
    stub_request(:get, IdentityConfig.store.dos_passport_composite_healthcheck_endpoint)
      .to_return_json({ status: 200, body: { status: 'UP' } })

    sign_in_and_2fa_user
    complete_doc_auth_steps_before_hybrid_handoff_step
    complete_hybrid_handoff_step
  end

  it 'returns to the choice of ID from the link for a different way' do
    expect(page).to have_current_path(idv_choose_id_type_path)
    click_on t('doc_auth.passport_chip.choose_link', app_name: APP_NAME)
    expect(page).to have_current_path(idv_passport_chip_path)
    expect(page).to have_content(t('doc_auth.passport_chip.heading', app_name: APP_NAME))

    click_on t('doc_auth.passport_chip.other_ways')

    expect(page).to have_current_path(idv_choose_id_type_path)
    expect(page).to have_content(t('doc_auth.headings.choose_id_type'))
    expect(page).not_to have_content(t('doc_auth.headings.text_message'))
  end

  it 'withdraws the link for good on leaving, and gives a new one when chosen again' do
    click_on t('doc_auth.passport_chip.choose_link', app_name: APP_NAME)
    withdrawn = DocumentCaptureSession.last
    PassportChip::StoredPortrait.keep(
      withdrawn.uuid, PassportChip::Portrait.new(image: 'photo', format: :jpeg)
    )
    expect(app_endpoint_status(withdrawn.uuid)).to eq(200)

    visit idv_passport_chip_path
    click_on t('doc_auth.passport_chip.other_ways')

    expect(PassportChip::StoredPortrait.image_for(withdrawn.uuid)).to be_nil
    expect(withdrawn.reload.cancelled_at).to be_present
    expect(app_endpoint_status(withdrawn.uuid)).to eq(410)
    expect(app_endpoint_status(withdrawn.uuid, 'selfie')).to eq(410)
    expect(app_endpoint_status(withdrawn.uuid, 'passkey')).to eq(410)

    visit idv_choose_id_type_path
    click_on t('doc_auth.passport_chip.choose_link', app_name: APP_NAME)

    expect(page).to have_current_path(idv_passport_chip_path)
    fresh = DocumentCaptureSession.last
    expect(fresh.uuid).not_to eq(withdrawn.uuid)
    expect(fresh.cancelled_at).to be_nil
    expect(fresh.document_type_requested).to eq(Idp::Constants::DocumentTypes::PASSPORT)
    expect(page.html).to include(fresh.uuid)
    expect(page.html).not_to include(withdrawn.uuid)
    expect(withdrawn.reload.cancelled_at).to be_present
    expect(app_endpoint_status(withdrawn.uuid)).to eq(410)
    expect(app_endpoint_status(withdrawn.uuid, 'selfie')).to eq(410)
    expect(app_endpoint_status(withdrawn.uuid, 'passkey')).to eq(410)
    expect(app_endpoint_status(fresh.uuid)).to eq(200)
  end

  def app_endpoint_status(uuid, step = nil)
    path = ['/api/verify/passport_chip', step].compact.join('/')
    page.driver.get(path, 'document-capture-session' => uuid)
    page.driver.status_code
  end
end
