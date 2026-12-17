# frozen_string_literal: true

module ApplicationHelper
  # The Login.gov logo. With dark mode on, a reader whose device prefers dark gets the white logo,
  # since the navy one would not show on a dark header.
  def logo_image_tag(**options)
    image = image_tag(asset_url('logo.svg'), alt: APP_NAME, **options)
    return image if !IdentityConfig.store.dark_mode_enabled

    content_tag(:picture) do
      safe_join(
        [
          tag.source(srcset: asset_url('logo-white.svg'), media: '(prefers-color-scheme: dark)'),
          image,
        ],
      )
    end
  end

  # Sets the page title
  def title=(title)
    content_for(:title) { title }
  end

  class MissingTitleError < StandardError; end

  # Shows the page title, or raises
  # @return [String]
  # @raise [MissingTitleError]
  def title
    content_for(:title).presence || (raise MissingTitleError, 'Missing title')
  rescue MissingTitleError => error
    if IdentityConfig.store.raise_on_missing_title
      raise error
    else
      NewRelic::Agent.notice_error(error)
      ''
    end
  end

  def extends_layout(layout, **locals, &block)
    if block.present?
      @view_flow.get(:layout).replace capture(&block) # rubocop:disable Rails/HelperInstanceVariable
    end

    render template: "layouts/#{layout}", locals:
  end

  def sp_session
    session.fetch(:sp, {})
  end

  def user_signing_up?
    params[:confirmation_token].present? || (
      current_user && !MfaPolicy.new(current_user).two_factor_enabled?
    )
  end

  def idv_requested?
    resolved_authn_context_result.identity_proofing?
  end

  def cancel_link_text
    if user_signing_up?
      t('links.cancel_account_creation')
    else
      t('links.cancel')
    end
  end

  def desktop_device?
    !BrowserCache.parse(request.user_agent).mobile?
  end
end
