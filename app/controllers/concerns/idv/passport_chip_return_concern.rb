# frozen_string_literal: true

module Idv
  # Remembers what a capture session was doing when a person left a step
  # where photographing an ID had gone wrong to read their passport's chip
  # instead, so that leaving the chip page puts them back at that step.
  module PassportChipReturnConcern
    RETURN_SESSION_KEY = :passport_chip_return
    RECOVERY_PLACEMENTS = %w[document_capture_troubleshooting document_capture_error].freeze
    RESTORED = %w[document_type_requested passport_status doc_auth_vendor].freeze

    def remember_passport_chip_return(capture_session, placement:)
      return if placement.nil?
      return if session.dig(RETURN_SESSION_KEY, 'uuid') == capture_session.uuid
      restored = RECOVERY_PLACEMENTS.include?(placement) ? capture_session.attributes : {}
      session[RETURN_SESSION_KEY] = restored.slice(*RESTORED).merge(
        'placement' => placement, 'uuid' => capture_session.uuid,
      )
    end

    def passport_chip_return_placement
      session.dig(RETURN_SESSION_KEY, 'placement')
    end

    # @return [Boolean] Whether the person came from a step to go back to
    def restore_passport_chip_return(capture_session)
      remembered = session.delete(RETURN_SESSION_KEY).to_h
      return false if !RECOVERY_PLACEMENTS.include?(remembered['placement'])
      return false if remembered['document_type_requested'].blank?
      capture_session.update!(remembered.slice(*RESTORED))
      true
    end
  end
end
