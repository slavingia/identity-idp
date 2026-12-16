# frozen_string_literal: true

module Idv
  # Decides whether, and where, a person is offered reading their passport's
  # chip with the native app in place of photographing an ID. The offer is
  # made only on a device the link can open the app on, and each placement is
  # rolled out by its own percentage through one A/B test.
  class PassportChipOffer
    PLATFORMS = %w[iphone android desktop].freeze
    TOP_SUGGESTION = :top_suggestion
    RECOVERY_ONLY = :recovery_only

    attr_reader :bucket

    # @param [String, nil] user_agent
    # @param [Symbol, nil] bucket The person's bucket in AbTests::PASSPORT_CHIP_OFFER
    def initialize(user_agent:, bucket:)
      @user_agent = user_agent
      @bucket = bucket&.to_sym
    end

    # An iPad is left out because it cannot read a chip. A browser asked for
    # the desktop site says it is a desktop computer, and is treated as one.
    # @return [String, nil] One of PLATFORMS
    def platform
      return @platform if defined?(@platform)
      browser = BrowserCache.parse(@user_agent)
      @platform = if browser.device.iphone?
                    'iphone'
                  elsif browser.platform.android?
                    'android'
                  elsif !browser.device.mobile? && !browser.device.tablet? && !browser.bot?
                    'desktop'
                  end
    end

    def eligible?
      FeatureManagement.passport_chip_in_app_enabled? &&
        platform.present? &&
        IdentityConfig.store.passport_chip_offer_platforms.include?(platform)
    end

    # A suggestion above the choice of ID, on a phone the link opens the app on
    def top_suggestion?
      eligible? && phone? && bucket == TOP_SUGGESTION
    end

    # The link under the choice of ID that leads to a QR code, on a computer
    def desktop_link?
      eligible? && !phone? && bucket == TOP_SUGGESTION
    end

    # An offer where photographing an ID has gone wrong
    def recovery?
      eligible? && phone? && [TOP_SUGGESTION, RECOVERY_ONLY].include?(bucket)
    end

    # Whether the page that hands off to the app may be shown at all
    # @param [String, nil] placement Where an offer was taken
    # @return [Boolean] Whether that offer is one this person is made
    def placement?(placement)
      case placement
      when 'top_suggestion' then top_suggestion?
      when 'choose_id_link' then desktop_link?
      when 'document_capture_troubleshooting', 'document_capture_error' then recovery?
      else false
      end
    end

    def page?
      top_suggestion? || desktop_link? || recovery?
    end

    private

    def phone?
      platform != 'desktop'
    end
  end
end
