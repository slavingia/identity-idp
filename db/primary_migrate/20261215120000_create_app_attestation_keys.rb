# frozen_string_literal: true

# Hardware-backed keys that a native app has enrolled with an App Attest or
# Android key attestation. A row identifies an app install, not a person.
class CreateAppAttestationKeys < ActiveRecord::Migration[8.1]
  def change
    create_table :app_attestation_keys do |t|
      t.string :platform, null: false, comment: 'sensitive=false'
      t.string :key_id, null: false, comment: 'sensitive=false'
      t.text :public_key, null: false, comment: 'sensitive=false'
      t.string :app_id, null: false, comment: 'sensitive=false'
      t.bigint :sign_count, null: false, default: 0, comment: 'sensitive=false'
      t.datetime :last_verified_at, comment: 'sensitive=false'
      t.timestamps comment: 'sensitive=false'

      t.index %i[platform key_id], unique: true
    end
  end
end
