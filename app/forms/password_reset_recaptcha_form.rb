# frozen_string_literal: true

class PasswordResetRecaptchaForm < RecaptchaForm
  RECAPTCHA_ACTION = 'password_reset'

  def exempt?
    score_threshold.zero?
  end

  private

  def score_threshold
    return 0.0 if attested_app_exempt?
    IdentityConfig.store.password_reset_recaptcha_score_threshold
  end
end
