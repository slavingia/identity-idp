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
    )
    response.body = page.to_json
    response.content_type = 'application/json'
  end
end
