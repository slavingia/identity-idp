# frozen_string_literal: true

module NativeAppPageConcern
  extend ActiveSupport::Concern

  REQUEST_HEADER = 'X-Login-App'
  REQUEST_HEADER_VALUE = '1'

  included do
    after_action :render_native_app_page, if: :native_app_page_requested?
  end

  private

  def native_app_page_requested?
    IdentityConfig.store.native_app_page_json_enabled &&
      request.headers[REQUEST_HEADER] == REQUEST_HEADER_VALUE
  end

  def render_native_app_page
    return if response.media_type != 'text/html' || response.redirect? || response.body.blank?

    page = NativeAppPage.new(
      html: response.body,
      controller_path:,
      path: request.path,
      csrf_token: form_authenticity_token,
      host: request.host,
      capture: native_app_page_capture,
      extra_data: native_app_page_account_data.merge(native_app_page_data),
      extra_links: native_app_page_links,
      extra_forms: native_app_page_forms,
    )
    response.body = page.to_json
    response.content_type = 'application/json'
  end

  # The step an app does itself in place of this page. Overridden where there is one.
  def native_app_page_capture
    nil
  end

  # What a controller adds to its page's data. Overridden where there is any.
  def native_app_page_data
    {}
  end

  # Links a controller adds to its page's own. Overridden where there are any.
  def native_app_page_links
    []
  end

  # What the person still has to do to finish verifying, when it is done elsewhere
  def native_app_page_pending
    if current_user.pending_in_person_enrollment
      'in_person'
    elsif current_user.gpo_verification_pending_profile?
      'letter'
    end
  end

  # Signing out is a button in the website's header, outside the main
  # content. A signed-in page's description has it as a form of its own.
  def native_app_page_forms
    return [] if !respond_to?(:user_signed_in?, true) || !user_signed_in?

    [
      {
        id: 'sign_out',
        action: logout_path,
        method: 'delete',
        legend: nil,
        fields: [
          { name: 'authenticity_token',
            type: 'hidden',
            value: form_authenticity_token,
            checked: false },
        ],
        submits: [{ label: t('links.sign_out'), primary: false }],
      },
    ]
  end

  def native_app_page_account_data
    return {} if !respond_to?(:user_fully_authenticated?, true) || !user_fully_authenticated?

    {
      email: current_user.last_sign_in_email_address&.email,
      identity_verified: current_user.identity_verified?,
      session_expires_in: IdentityConfig.store.session_timeout_in_seconds,
      pending: native_app_page_pending,
    }.compact
  end
end
