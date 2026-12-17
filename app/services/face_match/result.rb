# frozen_string_literal: true

module FaceMatch
  # What a comparison of a reference portrait with a live capture found.
  # `live` is nil when the adapter does not judge liveness at all, which is
  # different from judging that the capture was not live. `usable` is false
  # when the capture was too poor to compare, for example with no face found.
  Result = Struct.new(
    :match, :live, :score, :threshold, :vendor, :model, :version, :error, :usable,
    :liveness_score,
    keyword_init: true
  ) do
    # The decision: the faces match, and the capture was judged live unless
    # liveness is not required.
    def passed?(liveness_required: true)
      return false if error.present? || match != true
      liveness_required ? live == true : live != false
    end

    # The reason a comparison did not pass, as the client is told.
    def failure(liveness_required: true)
      return nil if passed?(liveness_required:)
      return :selfie_quality if usable == false
      return :selfie_unavailable if error.present?
      return :selfie_not_live if live == false
      return :selfie_no_match if match != true
      :selfie_liveness_unavailable
    end

    def to_log
      to_h.slice(
        :match, :live, :score, :threshold, :vendor, :model, :version, :error, :usable,
        :liveness_score
      )
    end
  end
end
