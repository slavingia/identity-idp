# frozen_string_literal: true

module Idv
  module NativeAppInPersonConcern
    extend ActiveSupport::Concern

    private

    # Verifying at a post office begins with a search and a choice that the
    # website's script makes against two addresses that answer in JSON. An app
    # is told where they are and what the search takes.
    def native_app_page_data
      return {} if !IdentityConfig.store.native_app_document_step_enabled
      return {} if !IdentityConfig.store.in_person_proofing_enabled
      return {} if !Idv::InPersonConfig.enabled_for_issuer?(decorated_sp_session.sp_issuer)

      {
        in_person: {
          search: {
            action: idv_in_person_usps_locations_path,
            method: 'post',
            fields: %w[address[street_address] address[city] address[state] address[zip_code]],
          },
          choose: {
            action: idv_in_person_usps_locations_path,
            method: 'put',
            # Each field, and the part of a search result it is made from
            fields: {
              'usps_location[name]' => '{name}',
              'usps_location[street_address]' => '{address}',
              'usps_location[formatted_city_state_zip]' =>
                '{city}, {state}, {zip_code_5}-{zip_code_4}',
              'usps_location[weekday_hours]' => '{weekday_hours}',
              'usps_location[saturday_hours]' => '{saturday_hours}',
              'usps_location[sunday_hours]' => '{sunday_hours}',
            },
          },
          next: idv_in_person_path,
        },
      }
    end
  end
end
