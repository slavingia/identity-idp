# frozen_string_literal: true

module Idv
  # In the browser where the person is signed in: adds the passkey their phone
  # made during the hand-off to their account, or throws it away. This is the
  # step that ties the passkey to someone who has authenticated.
  class PassportChipPasskeyConfirmationsController < ApplicationController
    include RenderConditionConcern
    include Idv::AvailabilityConcern
    include IdvStepConcern
    include MfaSetupConcern

    check_or_render_not_found -> do
      IdentityConfig.store.passport_chip_in_app_enabled &&
        IdentityConfig.store.passport_chip_passkey_enabled
    end

    def update
      configuration = pending && current_user.webauthn_configurations.create(
        credential_public_key: pending.credential_public_key,
        credential_id: pending.credential_id,
        name: unique_name(pending.name.presence || DeviceName.from_user_agent(request.user_agent)),
        platform_authenticator: true,
        transports: pending.transports,
        authenticator_data_flags: pending.authenticator_data_flags,
        aaguid: pending.aaguid,
      )
      success = configuration&.persisted? == true
      if success
        PassportChip::PendingPasskey.discard(uuid)
        send_mfa_added_email(event_type: :webauthn_platform_added)
      end
      analytics.idv_passport_chip_passkey_confirmed(success:)

      render json: { added: success }, status: success ? :ok : :unprocessable_entity
    end

    def destroy
      PassportChip::PendingPasskey.discard(uuid)
      analytics.idv_passport_chip_passkey_confirmed(success: false, declined: true)

      render json: { added: false }
    end

    private

    def uuid
      idv_session.document_capture_session_uuid
    end

    def pending
      return @pending if defined?(@pending)
      @pending = uuid.present? ? PassportChip::PendingPasskey.for(uuid) : nil
    end

    def unique_name(name)
      taken = current_user.webauthn_configurations.where('name LIKE ?', "#{name}%").count
      taken.zero? ? name : "#{name} (#{taken})"
    end
  end
end
