# frozen_string_literal: true

# The step where the website asks for photos of an ID is the one a native app
# does itself. When a signed-in app reaches it, the page's description names
# the capture session the app's own submission is for, as the hand-off to a
# phone does, and the page that picks the result up.
module Idv
  module NativeAppDocumentStepConcern
    extend ActiveSupport::Concern
    include NativeAppInPersonConcern

    private

    def native_app_page_capture
      return if !IdentityConfig.store.native_app_document_step_enabled
      return if document_capture_session.nil? || document_capture_session.cancelled_at

      document_capture_session.update!(requested_at: Time.zone.now)
      idv_session.flow_path = 'hybrid'
      analytics.idv_native_app_document_step_offered
      { session: document_capture_session.uuid, next: idv_link_sent_path }
    end
  end
end
