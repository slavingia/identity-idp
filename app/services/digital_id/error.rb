# frozen_string_literal: true

module DigitalId
  # Raised when a presentation, or part of one, cannot be accepted. The code
  # says which check refused it.
  class Error < StandardError
    attr_reader :code

    def initialize(code, message = nil)
      @code = code
      super(message || code.to_s)
    end
  end
end
