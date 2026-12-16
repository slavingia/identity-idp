require 'rails_helper'

RSpec.feature 'passport chip hand-off step' do
  include DocAuthHelper
  include IdvStepHelper
  include PassportChipOfferHelper

  let(:top_suggestion) { 100 }
  let(:recovery) { 0 }
  let(:platforms) { ['iphone'] }
  let(:suggestion_button) { t('doc_auth.passport_chip.suggestion.button', app_name: APP_NAME) }

  before do
    stub_passport_chip_offer(top_suggestion:, recovery:, platforms:)
    allow(IdentityConfig.store).to receive(:passport_chip_passkey_enabled).and_return(true)
    stub_request(:get, IdentityConfig.store.dos_passport_composite_healthcheck_endpoint)
      .to_return_json({ status: 200, body: { status: 'UP' } })

    # A phone with JavaScript skips the hand-off step by itself. This driver
    # has none, so the step is answered the way a phone would have.
    sign_in_and_2fa_user
    complete_doc_auth_steps_before_hybrid_handoff_step
    complete_hybrid_handoff_step
  end

  after { reload_ab_tests_with_real_config }

  context 'on an iPhone, with the suggestion rolled out', driver: :mobile_rack_test do
    it 'suggests the app above the choices, and returns to them on leaving' do
      expect(page).to have_current_path(idv_choose_id_type_path)
      expect(page).to have_content(t('doc_auth.passport_chip.suggestion.heading'))
      expect(page).to have_content(t('doc_auth.forms.id_type_preference.drivers_license'))

      click_on suggestion_button
      expect(page).to have_current_path(idv_passport_chip_path(placement: 'top_suggestion'))
      expect(page).to have_content(t('doc_auth.passport_chip.heading', app_name: APP_NAME))

      click_on t('doc_auth.passport_chip.other_ways')

      expect(page).to have_current_path(idv_choose_id_type_path)
      expect(page).to have_content(t('doc_auth.headings.choose_id_type'))
      expect(page).not_to have_content(t('doc_auth.headings.text_message'))
    end

    it 'goes back to the choices when the browser goes back, with the link withdrawn' do
      click_on suggestion_button
      withdrawn = DocumentCaptureSession.last

      visit idv_link_sent_path
      expect(page).to have_current_path(idv_passport_chip_path)
      expect(page).not_to have_content(t('doc_auth.headings.text_message'))

      visit idv_choose_id_type_path

      expect(page).to have_current_path(idv_choose_id_type_path)
      expect(page).to have_content(t('doc_auth.headings.choose_id_type'))
      expect(app_endpoint_status(withdrawn.uuid)).to eq(410)

      visit idv_choose_id_type_path
      expect(page).to have_current_path(idv_choose_id_type_path)
      complete_choose_id_type_step
      expect(page).to have_current_path(idv_document_capture_path)
    end

    it 'does not show the page for a placement this person is not offered' do
      complete_choose_id_type_step
      visit idv_passport_chip_path(placement: 'choose_id_link')
      expect(page).to have_current_path(idv_choose_id_type_path)

      visit idv_passport_chip_path
      expect(page).to have_current_path(idv_choose_id_type_path)
    end

    it 'withdraws the link for good on leaving, and gives a new one when chosen again' do
      click_on suggestion_button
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
      click_on suggestion_button

      expect(page).to have_current_path(idv_passport_chip_path(placement: 'top_suggestion'))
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
  end

  context 'on an iPhone, with only the recovery offer rolled out', driver: :mobile_rack_test do
    let(:top_suggestion) { 0 }
    let(:recovery) { 100 }

    it 'does not show the page before an ID has been chosen, or for the suggestion' do
      visit idv_passport_chip_path(placement: 'document_capture_troubleshooting')
      expect(page).to have_current_path(idv_choose_id_type_path)

      visit idv_passport_chip_path(placement: 'top_suggestion')
      expect(page).to have_current_path(idv_choose_id_type_path)
      expect(page).to have_content(t('doc_auth.headings.choose_id_type'))
    end

    it 'goes back to photographing the ID when the browser goes back' do
      complete_choose_id_type_step
      visit idv_passport_chip_path(placement: 'document_capture_troubleshooting')
      withdrawn = DocumentCaptureSession.last
      expect(page).to have_content(t('doc_auth.passport_chip.heading', app_name: APP_NAME))

      visit idv_document_capture_path

      expect(page).to have_current_path(idv_document_capture_path)
      expect(DocumentCaptureSession.last.document_type_requested)
        .to eq(Idp::Constants::DocumentTypes::STATE_ID_CARD)
      expect(app_endpoint_status(withdrawn.uuid)).to eq(410)

      visit idv_choose_id_type_path
      expect(page).to have_current_path(idv_choose_id_type_path)
    end

    it 'offers the app where photographing an ID can go wrong, and returns there' do
      expect(page).to have_current_path(idv_choose_id_type_path)
      expect(page).not_to have_content(t('doc_auth.passport_chip.suggestion.heading'))

      complete_choose_id_type_step
      expect(page).to have_current_path(idv_document_capture_path)
      recovery_path = find('#document-capture-form')['data-passport-chip-path']
      expect(recovery_path)
        .to eq(idv_passport_chip_path(placement: 'document_capture_troubleshooting'))

      visit recovery_path
      expect(page).to have_content(t('doc_auth.passport_chip.heading', app_name: APP_NAME))

      click_on t('doc_auth.passport_chip.other_ways')

      expect(page).to have_current_path(idv_document_capture_path)
      expect(DocumentCaptureSession.last.document_type_requested)
        .to eq(Idp::Constants::DocumentTypes::STATE_ID_CARD)
    end
  end

  context 'on an iPhone, with nothing rolled out', driver: :mobile_rack_test do
    let(:top_suggestion) { 0 }

    it 'offers nothing anywhere, and the page itself is not shown' do
      expect(page).not_to have_content(t('doc_auth.passport_chip.suggestion.heading'))

      complete_choose_id_type_step
      expect(find('#document-capture-form')['data-passport-chip-path']).to be_nil

      visit idv_passport_chip_path
      expect(page).not_to have_content(t('doc_auth.passport_chip.heading', app_name: APP_NAME))
    end
  end

  context 'on an Android phone', driver: :android_rack_test do
    let(:recovery) { 0 }

    it 'offers nothing' do
      expect(page).to have_current_path(idv_choose_id_type_path)
      expect(page).not_to have_content(t('doc_auth.passport_chip.suggestion.heading'))

      complete_choose_id_type_step
      expect(find('#document-capture-form')['data-passport-chip-path']).to be_nil
    end
  end

  context 'on a computer' do
    it 'offers nothing by default' do
      expect(page).to have_current_path(idv_choose_id_type_path)
      expect(page).not_to have_content(t('doc_auth.passport_chip.suggestion.heading'))
      expect(page).not_to have_content(t('doc_auth.passport_chip.choose_link', app_name: APP_NAME))
    end

    context 'when desktop is among the platforms' do
      let(:platforms) { %w[iphone desktop] }

      it 'offers the page with the QR code from a link under the choices' do
        click_on t('doc_auth.passport_chip.choose_link', app_name: APP_NAME)

        expect(page).to have_current_path(idv_passport_chip_path(placement: 'choose_id_link'))
        expect(page).to have_content(t('doc_auth.passport_chip.scan'))

        click_on t('doc_auth.passport_chip.other_ways')
        expect(page).to have_current_path(idv_choose_id_type_path)
      end
    end
  end

  def app_endpoint_status(uuid, step = nil)
    path = ['/api/verify/passport_chip', step].compact.join('/')
    page.driver.get(path, 'document-capture-session' => uuid)
    page.driver.status_code
  end
end
