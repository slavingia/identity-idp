# frozen_string_literal: true

module FaceMatch
  module Adapters
    # The default: no comparison service is configured, so nothing matches.
    class Refusing
      VENDOR = 'none'

      def capture_kind
        nil
      end

      def begin_capture(reference: nil) # rubocop:disable Lint/UnusedMethodArgument
        nil
      end

      def compare(reference:, probe:, capture: nil) # rubocop:disable Lint/UnusedMethodArgument
        Result.new(match: false, vendor: VENDOR, error: :not_configured)
      end
    end
  end
end
