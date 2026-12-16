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

  it 'can be chosen again after leaving, and withdraws the link in between' do
    click_on t('doc_auth.passport_chip.choose_link', app_name: APP_NAME)
    capture_session = DocumentCaptureSession.last
    PassportChip::StoredPortrait.keep(
      capture_session.uuid, PassportChip::Portrait.new(image: 'photo', format: :jpeg),
    )
    click_on t('doc_auth.passport_chip.other_ways')

    expect(PassportChip::StoredPortrait.image_for(capture_session.uuid)).to be_nil

    expect(capture_session.reload.cancelled_at).to be_present
    expect(capture_session.document_type_requested).to be_nil

    click_on t('doc_auth.passport_chip.choose_link', app_name: APP_NAME)

    expect(page).to have_current_path(idv_passport_chip_path)
    expect(capture_session.reload.cancelled_at).to be_nil
  end
end
