# frozen_string_literal: true

module PassportChip
  # Verifies a digital ID presentation (an ISO 18013-5 mdoc response) and
  # returns the elements it carries. The checks a real implementation has to
  # make are: decrypt the response with the relying party's key, verify the
  # issuer's signature over the element digests against the issuer's root,
  # verify the device's signature over a session transcript that includes the
  # server's nonce, and check validity dates.
  #
  # No implementation exists yet. Until one does, every presentation is
  # refused, so a chip read is never treated as bound to its holder by one.
  class DigitalIdVerifier
    Result = Struct.new(:success, :elements, :error, keyword_init: true) do
      alias_method :success?, :success
    end

    def initialize(presentation:, nonce:)
      @presentation = presentation
      @nonce = nonce
    end

    def call
      Result.new(success: false, elements: {}, error: :digital_id_unsupported)
    end
  end
end
