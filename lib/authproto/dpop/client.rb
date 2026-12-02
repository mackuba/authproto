# frozen_string_literal: true

require 'json'
require 'uri'

require_relative '../errors'
require_relative '../http_helpers'
require_relative 'nonce_manager'
require_relative 'proof_generator'

module AuthProto
  module DPoP

    #
    # A helper for {AuthProto::Client} which coordinates generating DPoP proofs for requests and managing
    # server-provided nonces.
    #

    class Client
      include HTTPHelpers

      # Error raised on DPoP operation failures
      class Error < AuthProto::Error; end

      # Handles generating DPoP proofs for specific requests.
      # @return [ProofGenerator]
      attr_reader :proof_generator

      # Manages DPoP nonces assigned to request URI origins and loading & saving them to persistent storage.
      # @return [NonceManager]
      attr_reader :nonce_manager

      # Creates a new DPoP client together with proof generator and nonce manager helpers.
      #
      # @param nonce_ttl [Integer, nil] nonce lifetime in seconds, defaults to {Configuration#dpop_nonce_lifetime}
      #
      def initialize(nonce_ttl: nil)
        @nonce_manager = NonceManager.new(ttl: nonce_ttl)
        @proof_generator = ProofGenerator.new
      end

      # Creates and signs a fresh DPoP proof JWT for authenticating a session's request to the given URI.
      #
      # @param session [State::Session] the session whose DPoP key is used to sign the proof
      # @param method [String] request HTTP method (may be lowercase)
      # @param uri [String, URI::HTTPS] absolute HTTPS URL to which the request is made (query & fragment are ignored)
      # @param access_token [String, nil] access token used in the request to bind the proof to
      #
      # @return [JOSE::SignedBinary] signed DPoP JWT in string form
      # @raise [Error] if URI parsing, nonce lookup or signing fails
      #
      def generate_proof(session:, method:, uri:, access_token: nil)
        nonce = @nonce_manager.get(url: uri, session_id: session.session_id)

        @proof_generator.generate(
          key_set: session.dpop_key,
          method: method,
          uri: uri,
          nonce: nonce,
          access_token: access_token
        )
      rescue StandardError => e
        raise Error, "Failed to generate proof: #{e.message}"
      end

      # Extracts a nonce returned by the server from the `DPoP-Nonce` header in the response and stores it in the
      # configured storage for use in subsequent requests to the same origin. The response is required to have
      # a valid `DPoP-Nonce` header – a response with no such header or with multiple matching headers is rejected.
      #
      # To ensure that the client correctly manages and applies the nonces, you need to either call this method
      # after every request passing it the received response (for both successful and error responses), or wrap
      # requests in calls to {#with_nonce_handling}.
      #
      # @param session_id [String] identifier of the session that made the request
      # @param response [Hash{Symbol => Object}] HTTP response as a hash with `:status`, `:headers` and `:body`
      # @param url [String, URI::HTTPS] the URL to which the request was made
      # @raise [Error] if nonce validation or persistence fails
      #
      def process_response(response, url:, session_id:)
        validate_response_fields(response)

        if response[:headers].keys.count { |name| name.casecmp?('DPoP-Nonce') } > 1
          raise Error, "Multiple DPoP-Nonce headers"
        end

        nonce = response_header(response, 'DPoP-Nonce')

        if nonce.nil? || nonce == ''
          raise Error, "Missing DPoP-Nonce header"
        end

        # Store new nonce for future requests
        @nonce_manager.update(nonce: nonce, url: url, session_id: session_id)
      rescue StandardError => e
        raise Error, "Failed to process response: #{e.message}"
      end

      # Analyzes a received HTTP response and checks if it includes a `"use_dpop_nonce"` error code,
      # which indicates that a request needs to be repeated with a new nonce.
      #
      # The nonce error is detected in both HTTP 400 Bad Request responses with a JSON body, returned for OAuth flow
      # and token requests, and in HTTP 401 Unauthorized requests with a `"WWW-Authenticate"` header, returned from
      # data requests to the resource server.
      #
      # @param response [Hash{Symbol => Object}] HTTP response as a hash with `:status`, `:headers` and `:body`
      # @return [Boolean] whether the response indicates that the server requires a retry with a new nonce
      # @raise [Error] if the response or its headers have an invalid type
      #
      def has_nonce_error?(response)
        validate_response_fields(response)

        case response_status(response)
        when 400
          return false unless response[:body].is_a?(String)

          begin
            data = JSON.parse(response[:body])
            data.is_a?(Hash) && data['error'] == DPoP::ERROR_USE_NONCE
          rescue JSON::ParserError
            false
          end
        when 401
          challenge = response_header(response, 'WWW-Authenticate')
          nonce_challenge?(challenge)
        else
          false
        end
      end

      # Makes a request in the passed block, analyzes the received response, and if the response includes
      # a `"use_dpop_nonce"` error, repeats the same request (calling the block again) with an updated nonce.
      # Updated nonce is extracted from the response after both requests and saved into storage
      # (via {#process_response}).
      #
      # The block should make a single request with a DPoP proof generated using the nonce stored in the AuthProto
      # storage, if available (e.g. using {AuthProto::Client#auth_headers}), and should return the received response
      # in the form of a hash with `:status`, `:headers` and `:body`. The block will be called either once (if the
      # request succeeds, or fails with an error other than `"use_dpop_nonce"`), or twice if the first request returns
      # `"use_dpop_nonce"` (with the method updating the nonce saved in the storage before the second request).
      #
      # @example
      #   endpoint = "https://#{pds_host}/xrpc/app.bsky.feed.getTimeline"
      #
      #   response = client.with_nonce_handling(session_id, endpoint) do
      #     headers = client.auth_headers(
      #       session_id: session_id,
      #       method: 'GET',
      #       url: endpoint
      #     )
      #
      #     res = Net::HTTP.get_response(URI(endpoint), headers)
      #
      #     { headers: res.to_hash, body: res.body, status: res.code }
      #   end
      #
      # @param session_id [String] ID of the session making the request
      # @param url [String, URI::HTTPS] the URL to which the request is being made
      #
      # @yield block which should make one HTTP request using a fresh DPoP proof
      # @yieldreturn [Hash{Symbol => Object}] HTTP response as a hash with `:status`, `:headers` and `:body`
      #
      # @return [Hash{Symbol => Object}] the final response hash (from the second or the only request)
      # @raise [Error] if a response lacks a valid nonce or nonce persistence fails
      #
      def with_nonce_handling(session_id, url)
        response = yield

        process_response(response, url: url, session_id: session_id)

        if has_nonce_error?(response)
          response = yield

          process_response(response, url: url, session_id: session_id)
        end

        response
      end


      private

      def validate_response_fields(response)
        raise Error, "Expected a response hash" unless response.is_a?(Hash)

        missing_keys = %i[status headers body].reject { |key| response.key?(key) }

        unless missing_keys.empty?
          raise Error, "Missing response keys: #{missing_keys.join(', ')}"
        end

        raise Error, "Missing or invalid response headers" unless response[:headers].is_a?(Hash)
      end

      def nonce_challenge?(challenge)
        authentication_challenge(challenge, scheme: 'DPoP')&.fetch('error', nil) == DPoP::ERROR_USE_NONCE
      end
    end
  end
end
