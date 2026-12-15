# frozen_string_literal: true

class NativeAppAssociationController < ApplicationController
  include RenderConditionConcern

  prepend_before_action :skip_session_load
  prepend_before_action :skip_session_expiration

  check_or_render_not_found -> { IdentityConfig.store.native_app_association_enabled }

  def apple
    render json: presenter.apple_app_site_association
  end

  def android
    render json: presenter.asset_links
  end

  private

  def presenter
    NativeAppAssociationPresenter.new
  end
end
