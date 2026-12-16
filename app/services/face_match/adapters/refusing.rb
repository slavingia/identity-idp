# frozen_string_literal: true

module FaceMatch
  module Adapters
    # The default: no comparison service is configured, so nothing matches.
    class Refusing
      VENDOR = 'none'

      def begin_capture(reference: nil)
        nil
      end

      def compare(reference:, probe:, capture: nil)
        Result.new(match: false, vendor: VENDOR, error: :not_configured)
      end
    end
  end
end
