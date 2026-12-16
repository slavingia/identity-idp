require 'rails_helper'

RSpec.describe Idv::PassportChipReadsController do
  include PassportChipHelper

  let(:enabled) { true }
  let(:attested) { true }
  let(:user) { create(:user) }
  let(:document_capture_session) do
    DocumentCaptureSession.create!(user:, requested_at: Time.zone.now)
  end
  let(:uuid) { document_capture_session.uuid }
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
  let(:chip_data_groups) { { 1 => passport_data_group_1, 14 => 'security infos'.b } }
  let(:sod) do
    passport_security_object(data_groups: chip_data_groups, signer_key:, signer_certificate:)
  end
  let(:nonce) { 'issued-nonce' }
  let(:clone_checks) { [{ method: 'Chip Authentication', ok: true }] }
  let(:params) do
    {
      document_capture_session_uuid: uuid,
      nonce:,
      sod: Base64.strict_encode64(sod),
      data_groups: chip_data_groups.to_h do |number, contents|
        [number.to_s, Base64.strict_encode64(contents)]
      end,
      device: { access: 'PACE', clone_checks: },
    }
  end
  let(:mrz_response) { DocAuth::Response.new(success: true, extra: { vendor_name: 'DoS' }) }

  before do
    stub_analytics
    allow(IdentityConfig.store).to receive(:passport_chip_in_app_enabled).and_return(enabled)
    allow(IdentityConfig.store).to receive(:native_app_attestation_enabled).and_return(true)
    allow(IdentityConfig.store).to receive(:passport_chip_csca_certificates)
      .and_return([country_certificate.to_pem])
    allow(controller).to receive(:app_attested?).and_return(attested)
    allow(DocAuth::Dos::Requests::MrzRequest).to receive(:new)
      .and_return(instance_double(DocAuth::Dos::Requests::MrzRequest, fetch: mrz_response))
  end

  describe '#show' do
    it 'says what the server asks for and can check, from configuration' do
      allow(IdentityConfig.store).to receive(:passport_chip_portrait_requested).and_return(true)
      allow(IdentityConfig.store).to receive(:passport_chip_digital_id_enabled).and_return(true)
      allow(IdentityConfig.store).to receive(:passport_chip_digital_id_trusted_issuers)
        .and_return('apple_identity_document' => ['-----BEGIN CERTIFICATE-----'])

      body = JSON.parse(get(:show, params: { 'document-capture-session' => uuid }).body)

      expect(body).to include(
        'portrait' => true, 'digital_id' => { 'apple_identity_document' => true },
      )
    end

    subject(:response) { get :show, params: { 'document-capture-session' => uuid } }

    it 'issues a nonce that is also the attestation challenge for this capture session' do
      body = JSON.parse(response.body, symbolize_names: true)

      expect(body[:expires_in]).to eq(300)
      expect(session[:app_attestation_challenge]['value']).to eq(body[:nonce])
      expect(session[:passport_chip_nonce]).to eq('value' => body[:nonce], 'uuid' => uuid)
      expect(@analytics).to have_logged_event(:idv_passport_chip_read_requested)
    end

    context 'when configured to hint at the account' do
      before do
        allow(IdentityConfig.store).to receive(:passport_chip_account_hint_enabled)
          .and_return(true)
      end

      it 'returns the masked email address of the account the read is for' do
        get :show, params: { 'document-capture-session' => uuid }

        expect(JSON.parse(response.body)['account']).to eq(
          EmailMasker.mask(user.last_sign_in_email_address.email),
        )
      end
    end

    context 'with an unknown capture session' do
      let(:uuid) { 'unknown' }

      it { is_expected.to have_http_status(:not_found) }
    end

    context 'with a capture session that has expired' do
      let(:document_capture_session) do
        DocumentCaptureSession.create!(user:, requested_at: 1.day.ago)
      end

      it { is_expected.to have_http_status(:not_found) }
    end

    context 'with a capture session that was cancelled' do
      before { document_capture_session.update!(cancelled_at: Time.zone.now) }

      it { is_expected.to have_http_status(:gone) }
    end

    context 'when app attestation is off, so no read could be accepted' do
      before do
        allow(IdentityConfig.store).to receive(:native_app_attestation_enabled).and_return(false)
      end

      it { is_expected.to have_http_status(:not_found) }
    end

    context 'when disabled' do
      let(:enabled) { false }

      it { is_expected.to have_http_status(:not_found) }
    end
  end

  describe '#create' do
    subject(:response) { post :create, params:, as: :json }

    before do
      session[:passport_chip_nonce] = { 'value' => 'issued-nonce', 'uuid' => uuid }
    end

    it 'stores the result on the capture session and answers without personal data' do
      expect(JSON.parse(response.body)).to eq('verified' => true)

      result = document_capture_session.reload.load_result
      expect(result.success?).to eq(true)
      expect(result.pii_from_doc.to_h).to include(
        first_name: 'ANNA',
        last_name: 'ERIKSSON',
        dob: '1974-08-12',
        document_number: 'L898902C3',
        document_type_received: 'passport',
      )
      expect(document_capture_session.passport_requested?).to eq(true)
      expect(session[:passport_chip_nonce]).to be_nil
      expect(@analytics).to have_logged_event(
        :idv_passport_chip_read_submitted,
        hash_including(success: true, attested: true, access: 'PACE', error: nil),
      )
    end

    context 'when the server asks for the chip photo' do
      before do
        allow(IdentityConfig.store).to receive(:passport_chip_portrait_requested)
          .and_return(true)
      end

      it 'refuses a read without it' do
        expect(JSON.parse(response.body)).to eq(
          'verified' => false, 'error' => 'portrait_missing',
        )
      end
    end

    context 'with a digital ID on its own' do
      let(:params) do
        {
          document_capture_session_uuid: uuid,
          nonce:,
          digital_id: {
            format: 'apple_identity_document',
            response: Base64.strict_encode64('encrypted'),
          },
        }
      end

      before do
        allow(IdentityConfig.store).to receive(:passport_chip_digital_id_enabled)
          .and_return(true)
      end

      it 'is refused, because no issuer is trusted and no verifier is built' do
        expect(JSON.parse(response.body)).to eq(
          'verified' => false, 'error' => 'digital_id_no_trusted_issuer',
        )
      end

      it 'is refused when disabled' do
        allow(IdentityConfig.store).to receive(:passport_chip_digital_id_enabled)
          .and_return(false)

        expect(JSON.parse(response.body)).to eq(
          'verified' => false, 'error' => 'digital_id_unsupported',
        )
      end
    end

    context 'when the chip has an Active Authentication key' do
      let(:chip_key) { OpenSSL::PKey::EC.generate('prime256v1') }
      let(:chip_data_groups) { super().merge(15 => passport_data_group_15(chip_key)) }
      let(:signed_nonce) { nonce }
      let(:signature) do
        passport_plain_ecdsa(
          chip_key, PassportChip::ActiveAuthentication.challenge(signed_nonce), 'SHA256'
        )
      end
      let(:params) do
        super().merge(active_authentication: { signature: Base64.strict_encode64(signature) })
      end

      it 'accepts a signature over the challenge derived from the nonce' do
        expect(JSON.parse(response.body)).to eq('verified' => true)
      end

      context 'and the signature answers another nonce' do
        let(:signed_nonce) { 'a-nonce-from-an-earlier-read' }

        it 'is refused and a failed result is stored' do
          expect(response).to have_http_status(:unprocessable_entity)
          expect(JSON.parse(response.body)).to eq(
            'verified' => false, 'error' => 'active_authentication',
          )
          expect(document_capture_session.reload.load_result.success?).to eq(false)
        end
      end

      context 'and no signature is sent' do
        let(:params) { super().except(:active_authentication) }

        it 'is refused' do
          expect(JSON.parse(response.body)).to eq(
            'verified' => false, 'error' => 'active_authentication',
          )
        end
      end
    end

    context 'without a verified app attestation' do
      let(:attested) { false }

      it 'refuses the read and stores nothing' do
        expect(response).to have_http_status(:unprocessable_entity)
        expect(JSON.parse(response.body)).to eq('verified' => false, 'error' => 'attestation')
        expect(document_capture_session.reload.load_result).to be_nil
      end
    end

    context 'with a nonce that was not issued for this capture session' do
      let(:nonce) { 'another' }

      it 'refuses the read' do
        expect(JSON.parse(response.body)).to eq('verified' => false, 'error' => 'nonce')
      end
    end

    context 'when the app reports that a clone check failed' do
      let(:clone_checks) { [{ method: 'Active Authentication', ok: false }] }

      it 'refuses the read' do
        expect(JSON.parse(response.body)).to eq('verified' => false, 'error' => 'clone_check')
      end
    end

    context 'when the app reports no clone check' do
      let(:clone_checks) { [] }

      it 'refuses the read' do
        expect(JSON.parse(response.body)).to eq('verified' => false, 'error' => 'clone_check')
      end
    end

    context 'with a read that fails passive authentication' do
      let(:params) do
        super().merge(
          data_groups: {
            '1' => Base64.strict_encode64(passport_data_group_1(passport_mrz(expiry: '330415'))),
          },
        )
      end

      it 'refuses the read and records the failed attempt' do
        expect(JSON.parse(response.body)).to eq(
          'verified' => false, 'error' => 'data_group_hash',
        )
        expect(document_capture_session.reload.load_result.success?).to eq(false)
      end
    end
  end
end
