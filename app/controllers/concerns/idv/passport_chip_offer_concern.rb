# frozen_string_literal: true

module Idv
  module PassportChipOfferConcern
    extend ActiveSupport::Concern

    PLACEMENTS = %w[
      top_suggestion
      choose_id_link
      document_capture_troubleshooting
      document_capture_error
    ].freeze

    included do
      include AbTestingConcern
    end

    def passport_chip_offer
      @passport_chip_offer ||= Idv::PassportChipOffer.new(
        user_agent: request.user_agent,
        bucket: ab_test_bucket(:PASSPORT_CHIP_OFFER, user: passport_chip_offer_user),
      )
    end

    def passport_chip_offer_user
      analytics_user
    end

    # @return [String, nil] The placement a request names, if it is one of ours
    def passport_chip_placement
      PLACEMENTS.find { |placement| placement == params[:placement].to_s }
    end

    def log_passport_chip_offered(placement)
      analytics.idv_passport_chip_offered(
        placement:,
        platform: passport_chip_offer.platform,
        flow_path: passport_chip_offer_flow_path,
      )
    end

    def passport_chip_offer_flow_path
      'standard'
    end

    # Makes the offer on a page that says a photographed ID could not be used,
    # where that page offers other things to try.
    def passport_chip_recovery_path_for(error_code)
      return if SocureErrorPresenter::NO_OPTIONS.include?(error_code&.to_sym)
      offer_passport_chip_recovery('document_capture_error')
    end

    # Makes the offer on a step where photographing an ID can go wrong.
    # @return [String, nil] Where the offer leads, if it is made
    def offer_passport_chip_recovery(placement)
      return if !passport_chip_offer.recovery?
      log_passport_chip_offered(placement)
      @passport_chip_recovery_path =
        if passport_chip_offer_flow_path == 'hybrid'
          idv_hybrid_mobile_passport_chip_path(placement:)
        else
          idv_passport_chip_path(placement:)
        end
    end
  end
end
