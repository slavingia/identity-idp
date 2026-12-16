require 'rails_helper'

RSpec.describe Idv::PassportChipPasskeyConfirmationsController do
  include FlowPolicyHelper

  let(:user) { create(:user, :fully_registered) }
  let(:document_capture_session) do
    DocumentCaptureSession.create!(user:, requested_at: Time.zone.now)
  end
  let(:uuid) { document_capture_session.uuid }
  let(:pending) do
    PassportChip::PendingPasskey.new(
      id: uuid,
      credential_id: Base64.strict_encode64('credential-id'),
      credential_public_key: Base64.strict_encode64('public-key'),
      transports: ['internal'],
      authenticator_data_flags: { up: true, uv: true, be: true, bs: true, at: true, ed: false },
      aaguid: 'adce0002-35bc-c60a-648b-0b25f1f05503',
      name: 'This phone',
    )
  end

  before do
    stub_sign_in(user)
    stub_up_to(:agreement, idv_session: subject.idv_session)
    subject.idv_session.document_capture_session_uuid = uuid
    stub_analytics
    allow(IdentityConfig.store).to receive_messages(
      passport_chip_in_app_enabled: true,
      native_app_attestation_enabled: true,
      passport_chip_passkey_enabled: true,
    )
  end

  describe '#update' do
    it 'adds the passkey the phone made to the signed-in account and tells the person' do
      PassportChip::PendingPasskey.keep(pending)

      put :update

      expect(JSON.parse(response.body)).to eq('added' => true)
      expect(user.reload.webauthn_configurations.first).to have_attributes(
        name: 'This phone', platform_authenticator: true, transports: ['internal'],
      )
      expect(PassportChip::PendingPasskey.for(uuid)).to be_nil
      expect(user.events.where(event_type: :webauthn_platform_added).count).to eq(1)
      expect_delivered_email_count(1)
    end

    it 'adds nothing when no passkey is waiting' do
      put :update

      expect(response).to have_http_status(:unprocessable_entity)
      expect(user.reload.webauthn_configurations).to be_empty
    end

    it 'does not add a passkey waiting on another account\'s capture session' do
      other = DocumentCaptureSession.create!(user: create(:user), requested_at: Time.zone.now)
      PassportChip::PendingPasskey.keep(pending.tap { |one| one.id = other.uuid })

      put :update

      expect(user.reload.webauthn_configurations).to be_empty
    end
  end

  describe '#destroy' do
    it 'throws the waiting passkey away' do
      PassportChip::PendingPasskey.keep(pending)

      delete :destroy

      expect(PassportChip::PendingPasskey.for(uuid)).to be_nil
      expect(user.reload.webauthn_configurations).to be_empty
    end
  end
end
