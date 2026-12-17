# frozen_string_literal: true

module AppAttestation
  class Error < StandardError
    attr_reader :reason

    def initialize(reason)
      @reason = reason
      super(reason.to_s)
    end
  end
end
