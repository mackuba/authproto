# frozen_string_literal: true

require 'jose'
require 'json'

require_relative '../dpop'
require_relative '../errors'

module AuthProto
  module DPoP

    #
    # @api private
    #
    # Holds a key pair of ES256 signing keys used to sign DPoP proofs.
    #
    # The keys are held in memory and persisted in the configured storage in encrypted form, so subsequent
    # connections within the same session on the next launch reuse the same key pair. A key pair is generated
    # once for a given session when the session is registered, and is reused for the duration of the session,
    # across token refreshes.
    #

    class KeySet

      # Error raised when key operations fail
      class KeyError < AuthProto::Error; end

      # Type of elliptic curve used for the DPoP signing keys.
      # @return [String]
      CURVE = "P-256"

      private_constant :CURVE

      # Private key pair of P-256 elliptic curve keys used for DPoP signing.
      # @return [JOSE::JWK]
      attr_reader :key


      # Creates a {KeySet} from a stored EC P-256 JWK and validates it.
      #
      # @param jwk [Hash{String => Object}, JOSE::Map] JWK including both the public and private key
      # @return [KeySet] {KeySet} object wrapping the imported keypair
      # @raise [KeyError] if the import or key validation fails
      #
      def self.from_jwk(jwk)
        key = JOSE::JWK.from_map(jwk)
        new(key)
      rescue StandardError => e
        raise KeyError, "Failed to import key pair: #{e.message}"
      end

      # Creates a new KeySet instance with a new or existing key pair.
      #
      # @param key [JOSE::JWK] an existing keypair to use; call `KeySet.new` with no arguments to generate a new one
      # @raise [KeyError] if the provided key is invalid
      #
      def initialize(key = generate_keypair)
        @key = key
        validate_keypair
      end

      # Exports the public key for embedding in a DPoP proof.
      #
      # @return [Hash{String => Object}] JWK object with the public key, without private key data
      # @raise [KeyError] if public key export fails
      #
      def public_jwk
        @key.to_public_map.to_h
      rescue StandardError => e
        raise KeyError, "Failed to export public key: #{e.message}"
      end

      # Exports this keypair, including both the public and private key.
      #
      # @return [Hash{String => Object}] JWK object including the private key data in the `d` field
      # @raise [KeyError] if the key export fails
      #
      def private_jwk
        @key.to_map.to_h
      rescue StandardError => e
        raise KeyError, "Failed to export key pair: #{e.message}"
      end

      # Signs a provided JWT payload and header with the stored key pair.
      #
      # Hash keys are recursively converted to strings before signing, so the keys can be either strings or symbols.
      # The header must contain an `alg` field set to `"ES256"`.
      #
      # @param header [Hash{String, Symbol => Object}] JWT header object
      # @param payload [Hash{String, Symbol => Object}] JWT payload object
      # @return [JOSE::SignedBinary] compact JWS form (a string subclass)
      # @raise [KeyError] if encoding or signing fails
      #
      def sign_segments(header, payload)
        # Deep transform all symbol keys to strings
        header = deep_stringify_keys(header)
        payload = deep_stringify_keys(payload)

        if header['alg'].nil?
          raise KeyError, "missing alg key in the header"
        elsif header['alg'] != ALGORITHM
          raise KeyError, "unexpected algorightm in the header: #{header['alg'].inspect}, should be '#{ALGORITHM}'"
        end

        payload_string = JSON.generate(payload)

        jws_map = @key.sign(payload_string, header)
        jws_map.compact
      rescue StandardError => e
        raise KeyError, "Failed to sign segments: #{e.message}"
      end


      private

      def generate_keypair
        JOSE::JWK.generate_key([:ec, CURVE])
      rescue StandardError => e
        raise KeyError, "Failed to generate key pair: #{e.message}"
      end

      def deep_stringify_keys(obj)
        case obj
        when Hash
          obj.each_with_object({}) do |(k, v), hash|
            hash[k.to_s] = deep_stringify_keys(v)
          end
        when Array
          obj.map { |v| deep_stringify_keys(v) }
        else
          obj
        end
      end

      def validate_keypair
        raise KeyError, "Invalid key type: #{@key.kty}, must be :ec" unless @key.kty.is_a?(JOSE::JWK::KTY_EC)

        curve = @key.to_map['crv']
        raise KeyError, "Invalid curve: #{curve}, must be #{CURVE}" unless curve == CURVE

        # Verify that we can perform basic operations
        signed_map = @key.sign('test', { 'alg' => ALGORITHM }).compact
        verified, _ = @key.verify(signed_map)

        raise KeyError, "Key validation failed: signature verification error" unless verified
      rescue StandardError => e
        raise KeyError, "Key validation failed: #{e.message}"
      end
    end
  end
end
