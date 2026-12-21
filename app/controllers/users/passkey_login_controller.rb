# frozen_string_literal: true

module Users
  # Signs a user in from the sign-in page using only a passkey (face or touch unlock), skipping
  # the email address and password steps. A passkey assertion with user verification is both
  # "something you have" and "something you are or know", so it satisfies multi-factor
  # authentication on its own, the same way PIV/CAC sign-in does.
  class PasskeyLoginController < ApplicationController
    include TwoFactorAuthenticatableMethods
    include NewDeviceConcern

    before_action :confirm_passkey_sign_in_enabled
    before_action :redirect_signed_in_user

    def create
      session[:sign_in_flow] = :sign_in
      result = form.submit
      # A challenge is valid for a single attempt, whether or not it succeeded.
      session.delete(:passkey_sign_in_challenge)

      if !result.success?
        process_invalid_submission(result)
      elsif form.user.locked_out?
        process_locked_out_user(result)
      else
        process_valid_submission(result)
      end
    end

    def analytics_user
      form.user || AnonymousUser.new
    end

    private

    def form
      @form ||= PasskeyLoginForm.new(
        protocol: request.protocol,
        challenge: session[:passkey_sign_in_challenge],
        **passkey_params.to_h.symbolize_keys,
      )
    end

    # Permitting the parameters also discards any that aren't plain strings.
    def passkey_params
      params.permit(
        :credential_id,
        :authenticator_data,
        :client_data_json,
        :signature,
        :webauthn_error,
      )
    end

    def process_valid_submission(result)
      sign_in(:user, form.user)
      @new_device = set_new_device_session(nil)
      user_session[:platform_authenticator_available] = true
      track_submission(result)

      # These mirror the checks made after a valid email address and password, and are made before
      # the session is marked as authenticated.
      if user_is_banned?
        analytics.banned_user_redirect
        sign_out
        return redirect_to banned_user_url
      elsif user_account_creation_device_profile_failed?
        return redirect_to device_profiling_failed_url
      elsif pending_account_reset_request.present?
        return redirect_to account_reset_pending_url
      end

      handle_verification_for_authentication_context(
        result:,
        auth_method: TwoFactorAuthenticatable::AuthMethod::WEBAUTHN_PLATFORM,
        extra_analytics: { passkey_sign_in: true },
      )
      redirect_to next_step
    end

    def process_invalid_submission(result)
      track_submission(result)
      flash[:error] = result.first_error_message
      redirect_to new_user_session_url
    end

    def process_locked_out_user(result)
      track_submission(result, user_locked_out: true)
      presenter = TwoFactorAuthCode::MaxAttemptsReachedPresenter.new(
        'generic_login_attempts',
        form.user,
      )
      render_full_width('two_factor_authentication/_locked', locals: { presenter: })
    end

    def next_step
      if pii_requested_but_locked?
        capture_password_url
      elsif !current_user.accepted_rules_of_use_still_valid?
        rules_of_use_url
      else
        after_sign_in_path_for(current_user)
      end
    end

    def track_submission(result, user_locked_out: false)
      analytics.passkey_sign_in_submitted(
        **result,
        user_locked_out:,
        new_device: @new_device,
        sp_request_url_present: sp_session[:request_url].present?,
      )
    end

    def pending_account_reset_request
      DestructiveAccountReset::PendingRequestForUser.new(
        current_user,
      ).get_account_reset_request
    end

    def confirm_passkey_sign_in_enabled
      render_not_found if !FeatureManagement.passkey_sign_in_enabled?
    end

    def redirect_signed_in_user
      return if !current_user

      if user_fully_authenticated?
        redirect_to signed_in_url
      else
        redirect_to user_two_factor_authentication_url
      end
    end
  end
end
