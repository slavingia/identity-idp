# frozen_string_literal: true

module Idv
  # Takes a live capture of a person's face from the native app and has it
  # compared with the photo read from their passport's chip, which the issuing
  # country signed. The outcome becomes the selfie status of the capture
  # session's result, where the rest of identity verification already reads
  # it. The comparison belongs to the configured FaceMatch adapter.
  class PassportChipSelfiesController < ApplicationController
    include RenderConditionConcern
    include NativeAppCaptureConcern
    include PassportChipApiConcern

    NONCE_SESSION_KEY = :passport_chip_selfie_nonce
    MAX_IMAGE_BYTES = 4.megabytes.freeze
    MAX_LIVENESS_STEPS = 10
    STEP_KEYS = %i[ask shown_ms met_ms yaw].freeze

    prepend_before_action :confirm_app_version
    prepend_before_action :confirm_available
    check_or_render_not_found -> { IdentityConfig.store.passport_chip_portrait_requested }
    before_action :confirm_claim

    def show
      return refuse(:chip_read_missing) if reference.blank?

      capture = adapter.begin_capture(reference:)
      return refuse(:selfie_unavailable) if capture.nil? && vendor_capture?

      valid_for = capture&.delete('expires_in') || AppAttestation::RequestVerifier::CHALLENGE_TTL
      if capture
        PassportChip::LivenessSession.keep(
          document_capture_session.uuid, capture['session_id'], expires_in: valid_for
        )
      end
      nonce = issue_nonce(NONCE_SESSION_KEY)
      analytics.idv_passport_chip_selfie_requested(capture: capture&.dig('kind'))

      render json: { nonce:, expires_in: valid_for.to_i, capture: }.compact
    end

    def create
      failure = request_failure
      result = failure ? nil : compare
      failure ||= result.failure(liveness_required:)
      record(result) if result

      analytics.idv_passport_chip_selfie_submitted(
        success: failure.nil?,
        error: failure,
        attested: app_attested?,
        liveness_required:,
        **reported_liveness,
        **result&.to_log.to_h,
      )

      if failure
        refuse(failure)
      else
        render json: { verified: true }
      end
    end

    private

    # The chip read comes first and claims the capture session. This step is
    # only for the client that made that claim.
    def passport_chip_claim_allowed?
      false
    end

    def request_failure
      return :attestation if !app_attested?
      return :nonce if !consume_nonce(NONCE_SESSION_KEY)
      return :chip_read_missing if reference.blank?
      return :selfie_malformed if probe.bytesize > MAX_IMAGE_BYTES
      return :selfie_malformed if vendor_capture? && !vendor_capture_named?
      nil
    end

    def compare
      rate_limiter.increment!
      adapter.compare(reference:, probe:, capture: liveness_session)
    end

    # The session the server opened, never one the app names. It is taken
    # once, so a result cannot be judged twice.
    def liveness_session
      return nil if !vendor_capture?
      PassportChip::LivenessSession.take(document_capture_session.uuid)
    end

    def vendor_capture?
      adapter.capture_kind.present?
    end

    # With a vendor capture the app sends no picture, and what it says about
    # the session has to agree with what the server holds.
    def vendor_capture_named?
      liveness = params.dig(:selfie, :liveness)
      return false if !liveness.respond_to?(:[]) || params.dig(:selfie, :image).present?
      liveness[:provider].to_s == adapter.capture_kind
    end

    def record(result)
      passed = result.passed?(liveness_required:)
      return if result.error.present? || result.usable == false

      document_capture_session.store_selfie_status(passed ? :success : :fail)
      PassportChip::StoredPortrait.discard(document_capture_session.uuid) if passed
    end

    # What the app says it did to prompt a live capture. It is recorded with
    # the outcome and never decides it: a phone's own account of a challenge
    # is not a judgment the server can rely on.
    def reported_liveness
      liveness = params.dig(:selfie, :liveness)
      return {} if !liveness.respond_to?(:permit)
      transcript = liveness.permit(transcript: [:provider, :started, { steps: [[*STEP_KEYS]] }])
        .to_h['transcript'].to_h
      {
        liveness_provider: liveness[:provider].to_s.first(40).presence,
        liveness_transcript: transcript.merge(
          'steps' => Array(transcript['steps']).first(MAX_LIVENESS_STEPS),
        ).presence,
      }
    end

    def reference
      return @reference if defined?(@reference)
      @reference = PassportChip::StoredPortrait.image_for(document_capture_session.uuid)
    end

    def probe
      @probe ||= Base64.decode64(params.dig(:selfie, :image).to_s)
    end

    def adapter
      @adapter ||= FaceMatch.adapter
    end

    def liveness_required
      FaceMatch.liveness_required?
    end
  end
end
