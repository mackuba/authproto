# frozen_string_literal: true

module AuthProto

  #
  # @api private
  #
  # This module includes an implementation of DPoP (Demonstrating Proof of Possession), including generating DPoP
  # proofs for requests and managing server nonces.
  #

  module DPoP

    # The signing algorithm used for JWT signatures of DPoP proofs.
    # @return [String]
    ALGORITHM = "ES256"

    # The OAuth response error code which indicates that the client needs to retry the request
    # with a server-provided DPoP nonce.
    # @return [String]
    ERROR_USE_NONCE = "use_dpop_nonce"
  end
end
