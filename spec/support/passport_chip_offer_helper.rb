module PassportChipOfferHelper
  IPHONE_USER_AGENT =
    'Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 ' \
    '(KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1'.freeze
  IPAD_USER_AGENT =
    'Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 ' \
    '(KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1'.freeze
  ANDROID_USER_AGENT =
    'Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 ' \
    '(KHTML, like Gecko) Chrome/137.0.0.0 Mobile Safari/537.36'.freeze
  DESKTOP_USER_AGENT =
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 ' \
    '(KHTML, like Gecko) Version/18.5 Safari/605.1.15'.freeze

  # Turns the passport chip offer on and puts everybody in one bucket of its A/B test.
  def stub_passport_chip_offer(top_suggestion: 0, recovery: 0, platforms: ['iphone'])
    allow(IdentityConfig.store).to receive_messages(
      doc_auth_passports_enabled: true,
      doc_auth_passports_percent: 100,
      passport_chip_in_app_enabled: true,
      native_app_attestation_enabled: true,
      passport_chip_offer_platforms: platforms,
      passport_chip_top_suggestion_percent: top_suggestion,
      passport_chip_recovery_percent: recovery,
    )
    reload_ab_tests
  end
end

Capybara.register_driver(:android_rack_test) do |app|
  Capybara::RackTest::Driver.new(
    app, headers: { 'HTTP_USER_AGENT' => PassportChipOfferHelper::ANDROID_USER_AGENT }
  )
end
