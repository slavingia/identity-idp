# frozen_string_literal: true

module Idv
  # Where the app link lands when the native app is not installed: the link is
  # claimed by the app through the association files, so a browser only gets
  # here on a phone without the app.
  class DigitalIdAppController < ApplicationController
    include RenderConditionConcern

    check_or_render_not_found -> { IdentityConfig.store.digital_id_in_app_enabled }

    def show
      analytics.idv_digital_id_visited(app_link: true)
    end
  end
end
