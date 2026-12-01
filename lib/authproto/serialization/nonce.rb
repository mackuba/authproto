# frozen_string_literal: true

require_relative '../dpop/nonce'
require_relative 'base'

module AuthProto
  module Serialization

    #
    # Handles serialization of Nonce objects
    #

    class Nonce < Base

      # Returns the envelope type used by this serializer.
      # @return [String] `Nonce`
      def type_identifier
        "StoredNonce"
      end

      private

      def validate_object(obj)
        return if obj.is_a?(AuthProto::DPoP::Nonce)

        raise ValidationError, "Expected Nonce object, got #{obj.class}"
      end

      def serialize_data(obj)
        {
          value: obj.value,
          origin: obj.origin,
          timestamp: obj.timestamp
        }
      end

      def deserialize_data(data)
        AuthProto::DPoP::Nonce.new(
          data["value"],
          data["origin"],
          timestamp: Time.at(data["timestamp"])
        )
      end
    end
  end
end
