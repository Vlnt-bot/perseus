import os
from fido2.server import Fido2Server
from fido2.webauthn import (
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    AttestationObject,
    AuthenticatorData,
    CollectedClientData,
    RegistrationResponse,
    AuthenticationResponse,
    AuthenticatorAttestationResponse,
    AuthenticatorAssertionResponse
)
from fido2.utils import websafe_encode, websafe_decode

RP_ID = os.getenv("RP_ID", "perseus.lyras.ai")
RP_NAME = "PERSEUS Identity Engine"

server = Fido2Server(PublicKeyCredentialRpEntity(id=RP_ID, name=RP_NAME))
_registration_state = {}
_auth_state = {}

def begin_registration(username, user_id, creds):
    user = PublicKeyCredentialUserEntity(id=str(user_id).encode(), name=username, display_name=username)
    exclude = [dict(id=websafe_decode(c.credential_id), type="public-key") for c in creds]
    opts, state = server.register_begin(user, exclude_credentials=exclude, user_verification="discouraged")
    _registration_state[user_id] = state
    return opts

def complete_registration(user_id, client_data_json_b64, attestation_object_b64):
    state = _registration_state.pop(user_id, None)
    
    client_data_json = websafe_decode(client_data_json_b64)
    attestation_object_bytes = websafe_decode(attestation_object_b64)
    
    attestation_response = AuthenticatorAttestationResponse(
        client_data_json=client_data_json,
        attestation_object=attestation_object_bytes
    )
    
    reg_response = RegistrationResponse(
        id=b"temp",
        raw_id=b"temp",
        response=attestation_response,
        type="public-key"
    )
    
    auth_data = server.register_complete(state, reg_response)
    return auth_data.credential_data, auth_data.sign_count

def begin_auth(user_id, creds):
    allow = [dict(id=websafe_decode(c.credential_id), type="public-key") for c in creds]
    opts, state = server.authenticate_begin(allow)
    _auth_state[user_id] = state
    return opts

def complete_auth(user_id, credential_id, client_data_json_b64, auth_data_b64, signature_b64, stored_public_key, stored_sign_count):
    state = _auth_state.pop(user_id, None)
    
    client_data_json = websafe_decode(client_data_json_b64)
    authenticator_data_bytes = websafe_decode(auth_data_b64)
    signature = websafe_decode(signature_b64)
    cred_id_bytes = websafe_decode(credential_id)
    
    assertion_response = AuthenticatorAssertionResponse(
        client_data_json=client_data_json,
        authenticator_data=authenticator_data_bytes,
        signature=signature
    )
    
    auth_response = AuthenticationResponse(
        id=credential_id,
        raw_id=cred_id_bytes,
        response=assertion_response,
        type="public-key"
    )
    
    auth_data = server.authenticate_complete(
        state,
        [{"id": cred_id_bytes, "type":"public-key", "public_key": stored_public_key, "sign_count": stored_sign_count}],
        auth_response
    )
    
    return True, auth_data.new_sign_count
