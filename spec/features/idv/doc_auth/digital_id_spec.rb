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

    it 'withdraws the link for good on leaving, and gives a new one when chosen again' do
      click_on t('doc_auth.digital_id.choose_link')
      withdrawn = DocumentCaptureSession.last
      expect(app_endpoint_status(withdrawn.uuid)).to eq(200)

      visit idv_digital_id_path
      click_on t('doc_auth.passport_chip.other_ways')

      expect(withdrawn.reload.cancelled_at).to be_present
      expect(app_endpoint_status(withdrawn.uuid)).to eq(410)

      visit idv_choose_id_type_path
      click_on t('doc_auth.digital_id.choose_link')

      expect(page).to have_current_path(idv_digital_id_path)
      fresh = DocumentCaptureSession.last
      expect(fresh.uuid).not_to eq(withdrawn.uuid)
      expect(fresh.cancelled_at).to be_nil
      expect(fresh.document_type_requested).to eq(Idp::Constants::DocumentTypes::WALLET_ID)
      expect(page.html).to include(fresh.uuid)
      expect(page.html).not_to include(withdrawn.uuid)
      expect(withdrawn.reload.cancelled_at).to be_present
      expect(app_endpoint_status(withdrawn.uuid)).to eq(410)
      expect(app_endpoint_status(fresh.uuid)).to eq(200)
    end
  end

  context 'on an iPhone, with the passport chip suggestion rolled out too',
          driver: :mobile_rack_test do
    include PassportChipOfferHelper

    let(:apple_wallet) { true }

    before do
      allow(IdentityConfig.store).to receive_messages(
        passport_chip_in_app_enabled: true,
        passport_chip_offer_platforms: ['iphone'],
        passport_chip_top_suggestion_percent: 100,
      )
      allow(DigitalId::Config).to receive(:app_offers_apple_wallet?).and_return(apple_wallet)
      reload_ab_tests
      visit idv_choose_id_type_path
    end

    after { reload_ab_tests_with_real_config }

    it 'keeps one small suggestion above the choices, and the wallet link under them' do
      body = page.html
      suggestion = body.index(t('doc_auth.passport_chip.suggestion.heading'))
      choices = body.index('doc_auth[choose_id_type_preference]')
      wallet_link = body.index(t('doc_auth.digital_id.choose_link'))

      expect(suggestion).to be < choices
      expect(choices).to be < wallet_link
      expect(page).to have_css(
        'a', text: t('doc_auth.passport_chip.suggestion.button', app_name: APP_NAME), count: 1
      )
      expect(page).not_to have_content('Apple Wallet')
    end

    it 'says on the page for the app that the app also takes an ID from Apple Wallet' do
      click_on t('doc_auth.passport_chip.suggestion.button', app_name: APP_NAME)

      expect(page).to have_content(
        t('doc_auth.passport_chip.suggestion.info_with_wallet', app_name: APP_NAME),
      )
    end

    context 'when the app cannot present an ID from Apple Wallet to this server' do
      let(:apple_wallet) { false }

      it 'does not say that it can' do
        click_on t('doc_auth.passport_chip.suggestion.button', app_name: APP_NAME)

        expect(page).to have_content(
          t('doc_auth.passport_chip.suggestion.info', app_name: APP_NAME),
        )
        expect(page).not_to have_content('Apple Wallet')
      end
    end
  end

  it 'goes back to the choices when the browser goes back, with the link withdrawn' do
    click_on t('doc_auth.digital_id.choose_link')
    withdrawn = DocumentCaptureSession.last

    visit idv_link_sent_path
    expect(page).to have_current_path(idv_digital_id_path)
    expect(page).not_to have_content(t('doc_auth.headings.text_message'))

    visit idv_choose_id_type_path

    expect(page).to have_current_path(idv_choose_id_type_path)
    expect(page).to have_content(t('doc_auth.headings.choose_id_type'))
    expect(withdrawn.reload.cancelled_at).to be_present
    expect(DocumentCaptureSession.last.uuid).not_to eq(withdrawn.uuid)
  end

  def app_endpoint_status(uuid)
    page.driver.get('/api/verify/digital_id', 'document-capture-session' => uuid)
    page.driver.status_code
  end
end
