# frozen_string_literal: true

class AddIndexWebauthnConfigurationsOnCredentialId < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def change
    # Passkey sign-in identifies the user from the credential alone, before the user is known.
    add_index :webauthn_configurations, :credential_id,
              algorithm: :concurrently,
              if_not_exists: true
  end
end
