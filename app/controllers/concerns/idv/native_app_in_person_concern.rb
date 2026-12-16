# frozen_string_literal: true

module Idv
  module NativeAppInPersonConcern
    extend ActiveSupport::Concern

    private

    # Where a native app finds the post office search, which the website
    # shows from its own script on the page that photographs an ID
    def native_app_page_data
      return {} if !native_app_in_person_offered?

      { in_person: { path: idv_in_person_location_path } }
    end

    def native_app_in_person_offered?
      IdentityConfig.store.native_app_document_step_enabled &&
        IdentityConfig.store.in_person_proofing_enabled &&
        Idv::InPersonConfig.enabled_for_issuer?(decorated_sp_session.sp_issuer)
    end

    def redirect_native_app_to_in_person_location
      return if !native_app_page_requested? || !native_app_in_person_offered?
      return if !idv_session.skip_doc_auth_from_how_to_verify && params[:step].blank?
      redirect_to idv_in_person_location_url
    end
  end
end
