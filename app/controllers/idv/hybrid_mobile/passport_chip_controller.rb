# frozen_string_literal: true

module Idv
  module HybridMobile
    # The same hand-off to the native app as Idv::PassportChipController, for a
    # person who is already on their phone because the computer they started
    # on sent them a link. The capture session is the one that computer is
    # waiting on, so a chip read lands where photos of an ID would have.
    class PassportChipController < ApplicationController
      include RenderConditionConcern
      include Idv::AvailabilityConcern
      include HybridMobileConcern
      include Idv::PassportChipOfferConcern
      include Idv::PassportChipReturnConcern

      check_or_render_not_found -> { FeatureManagement.passport_chip_in_app_enabled? }
      before_action :check_valid_document_capture_session
      before_action :confirm_offered, only: :show

      def show
        remember_passport_chip_return(document_capture_session, placement: passport_chip_placement)
        analytics.idv_passport_chip_visited(
          app_link: false,
          placement: passport_chip_return_placement,
          platform: passport_chip_offer.platform,
          flow_path: 'hybrid',
        )

        @app_link = idv_passport_chip_url('document-capture-session': document_capture_session.uuid)
      end

      # Continues to the page that sends the person back to their computer,
      # once the app's read has been accepted for this capture session.
      def update
        if document_capture_session.load_result&.success?
          session.delete(PassportChipReturnConcern::RETURN_SESSION_KEY)
          redirect_to idv_hybrid_mobile_capture_complete_url
        else
          flash[:error] = t('doc_auth.passport_chip.not_read_yet')
          redirect_to idv_hybrid_mobile_passport_chip_url
        end
      end

      # Leaves for where the person came from. The capture session is kept: the
      # computer is waiting on it, and its link is the one this phone was sent.
      def destroy
        placement = passport_chip_return_placement
        back_to_capture = restore_passport_chip_return(document_capture_session)
        if !back_to_capture
          document_capture_session.update!(passport_status: nil, document_type_requested: nil)
        end
        analytics.idv_passport_chip_left(placement:, flow_path: 'hybrid', via: 'button')

        redirect_to(
          back_to_capture ? idv_hybrid_mobile_document_capture_url :
            idv_hybrid_mobile_choose_id_type_url,
        )
      end

      private

      def confirm_offered
        placement = passport_chip_placement || passport_chip_return_placement
        allowed = passport_chip_offer.placement?(placement) && (
          !PassportChipReturnConcern::RECOVERY_PLACEMENTS.include?(placement) ||
            document_capture_session.document_type_requested.present?
        )
        redirect_to idv_hybrid_mobile_choose_id_type_url if !allowed
      end

      def passport_chip_offer_flow_path
        'hybrid'
      end
    end
  end
end
