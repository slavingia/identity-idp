# frozen_string_literal: true

module Idv
  module InPerson
    # The website's search for a post office and the choice of one are made by
    # its script. A native app is given them as a page like any other: one
    # field whose choices come from a search, and a form that posts the choice.
    class LocationController < UspsLocationsController
      include NativeAppPageConcern

      ONE_LINE_ADDRESS = /\A(?<street>[^,]+),\s*(?<city>[^,]+),\s*(?<state>[A-Za-z]{2}),?\s+
                           (?<zip>\d{5})(?:-\d{4})?\z/x

      check_or_render_not_found -> do
        IdentityConfig.store.native_app_document_step_enabled && native_app_page_requested?
      end
      before_action :confirm_two_factor_authenticated
      skip_before_action :confirm_authenticated_for_api

      def show
        idv_session.flow_path = 'standard'
        idv_session.opted_in_to_in_person_proofing = true
        idv_session.skip_doc_auth_from_how_to_verify = true
      end

      # Answers a search in the shape an app draws a list of choices from
      def search
        address = ONE_LINE_ADDRESS.match(params[:address].to_s.strip)
        return render json: { results: [], message: address_hint } if address.nil?

        candidate = UspsInPersonProofing::Applicant.new(
          address: address[:street].strip, city: address[:city].strip,
          state: address[:state].upcase, zip_code: address[:zip]
        )
        raise UspsLocationsError.new if !candidate.has_valid_address?

        locations = localized_locations(
          proofer.request_facilities(candidate, authn_context_enhanced_ipp?),
        )
        analytics.idv_in_person_locations_searched(
          success: locations.any?,
          result_total: locations.length,
          errors: locations.any? ? nil : 'No USPS locations found',
        )
        render json: {
          results: locations.map { |location| search_result(location) },
          message: locations.any? ? nil : none_found(params[:address]),
        }.compact
      end

      def update
        chosen = chosen_location
        if chosen.nil?
          flash[:error] = address_hint
          return redirect_to idv_in_person_location_url
        end

        enrollment.update!(
          selected_location_details: chosen,
          issuer: current_sp&.issuer,
          doc_auth_result: document_capture_session&.last_doc_auth_result,
          sponsor_id: enrollment_sponsor_id,
          document_type: nil,
        )
        redirect_to idv_in_person_url
      end

      private

      LOCATION_KEYS = %w[
        formatted_city_state_zip name saturday_hours street_address sunday_hours weekday_hours
      ].freeze

      def search_result(location)
        city_state_zip = "#{location[:city]}, #{location[:state]}, " \
                         "#{location[:zip_code_5]}-#{location[:zip_code_4]}"
        {
          value: {
            name: location[:name],
            street_address: location[:address],
            formatted_city_state_zip: city_state_zip,
            weekday_hours: location[:weekday_hours],
            saturday_hours: location[:saturday_hours],
            sunday_hours: location[:sunday_hours],
          }.to_json,
          label: location[:name],
          hint: [location[:address], city_state_zip, location[:distance]].compact.join(' · '),
        }
      end

      def chosen_location
        chosen = JSON.parse(params[:usps_location].to_s)
        return if !chosen.is_a?(Hash) || chosen['name'].blank?
        chosen.slice(*LOCATION_KEYS).transform_values(&:to_s)
      rescue JSON::ParserError
        nil
      end

      def address_hint
        t('in_person_proofing.body.location.po_search.one_line_hint')
      end

      def none_found(address)
        t('in_person_proofing.body.location.po_search.none_found', address:)
      end
    end
  end
end
