# frozen_string_literal: true

module PassportChip
  # Decides whether a chip that passed passive authentication has also been
  # told apart from a copy.
  #
  # Active Authentication is the one check the server repeats itself, so the
  # app's own report of it is ignored. Chip Authentication, and PACE with
  # Chip Authentication Mapping, happen between the phone and the chip; for
  # those the attested app's report is all there is. A chip that uses the
  # mapping need not say so in any file the country signed, so that check is
  # known only from the app.
  class CopyChecks
    # The names the app gives its entries in `device.clone_checks`.
    METHODS = {
      'Active Authentication' => :active_authentication,
      'Chip Authentication' => :chip_authentication,
      'Chip Authentication mapping' => :chip_authentication_mapping,
    }.freeze
    VOUCHED_BY_APP = %i[chip_authentication chip_authentication_mapping].freeze

    # @param [Array<Symbol>] offered What the signed security object shows the chip has
    # @param [Array<Hash>, nil] reported The app's entries, each with a method and ok
    # @param [Boolean] accept_none Whether a chip with no copy check is accepted
    def initialize(offered:, reported:, accept_none:)
      @offered = offered
      @reported = Array(reported).filter_map do |entry|
        kind = METHODS[entry[:method].to_s] if entry.respond_to?(:key?)
        [kind, entry[:ok] == true] if kind
      end
      @accept_none = accept_none
    end

    # @yieldreturn [Boolean] whether the chip's Active Authentication signature verified
    # @return [Symbol, nil] the error code, or nil when the read may be accepted
    def failure
      if vouched.any? { |_kind, ok| !ok }
        :clone_check
      elsif offered.include?(:active_authentication) && !yield
        :active_authentication
      elsif offered.include?(:chip_authentication) && passed_by_app.empty?
        :clone_check
      elsif checks.empty? && !@accept_none
        :copy_check_unavailable
      end
    end

    # The checks this read rests on, for analytics.
    def label
      checks.join('+').presence || 'none'
    end

    private

    attr_reader :offered, :reported

    def vouched
      reported.select { |kind, _ok| VOUCHED_BY_APP.include?(kind) }
    end

    def passed_by_app
      vouched.select { |_kind, ok| ok }.map(&:first)
    end

    def checks
      (offered + (passed_by_app & [:chip_authentication_mapping])).uniq
    end
  end
end
