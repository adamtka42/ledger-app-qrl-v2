from enum import IntEnum
from typing import Callable, Generator, List, Optional
from contextlib import contextmanager

from ragger.backend.interface import BackendInterface, RAPDU
from ragger.bip import pack_derivation_path


MAX_APDU_LEN: int = 255

CLA: int = 0xE0

class P1(IntEnum):
    # Parameter 1 for first APDU number.
    P1_START = 0x00
    # Parameter 1 for maximum APDU number.
    P1_MAX   = 0x03
    # Parameter 1 for screen confirmation for GET_PUBLIC_KEY.
    P1_CONFIRM = 0x01

class P2(IntEnum):
    # Parameter 2 for last APDU to receive.
    P2_LAST = 0x00
    # Parameter 2 for more APDU to receive.
    P2_MORE = 0x80

class InsType(IntEnum):
    GET_VERSION    = 0x03
    GET_APP_NAME   = 0x04
    GET_PUBLIC_KEY = 0x05
    SIGN_TX        = 0x06
    PROVIDE_TOKEN_METADATA = 0x0A
    REGISTER_CONTACT = 0x0F
    PROVIDE_CONTACT = 0x10
    GET_NAME_CHALLENGE = 0x11
    PROVIDE_TRUSTED_NAME = 0x12

class Errors(IntEnum):
    SW_TRUSTED_NAME_INVALID = 0x6A93
    SW_TRUSTED_NAME_UNTRUSTED = 0x6A94
    SW_TRUSTED_NAME_NO_ISSUER = 0x6A95
    SW_NAME_CHALLENGE_FAIL = 0xB00A
    SW_CONTACT_INVALID = 0x6A90
    SW_CONTACT_UNTRUSTED = 0x6A91
    SW_CONTACT_MISMATCH = 0x6A92
    SW_CONTACT_AUTH_FAIL = 0xB009
    SW_TOKEN_METADATA_INVALID  = 0x6A80
    SW_TOKEN_METADATA_UNTRUSTED = 0x6982
    SW_TOKEN_METADATA_NO_ISSUER = 0x6A88
    SW_DENY                    = 0x6985
    SW_WRONG_P1P2              = 0x6A86
    SW_WRONG_DATA_LENGTH       = 0x6A87
    SW_INS_NOT_SUPPORTED       = 0x6D00
    SW_CLA_NOT_SUPPORTED       = 0x6E00
    SW_WRONG_RESPONSE_LENGTH   = 0xB000
    SW_DISPLAY_BIP32_PATH_FAIL = 0xB001
    SW_DISPLAY_ADDRESS_FAIL    = 0xB002
    SW_DISPLAY_AMOUNT_FAIL     = 0xB003
    SW_TX_PARSING_FAIL         = 0xB005
    SW_TX_HASH_FAIL            = 0xB006
    SW_BAD_STATE               = 0xB007
    SW_SIGNATURE_FAIL          = 0xB008


def split_message(message: bytes, max_size: int) -> List[bytes]:
    return [message[x:x + max_size] for x in range(0, len(message), max_size)]


class BoilerplateCommandSender:
    def __init__(self, backend: BackendInterface) -> None:
        self.backend = backend


    def get_app_and_version(self) -> RAPDU:
        return self.backend.exchange(cla=0xB0,  # specific CLA for BOLOS
                                     ins=0x01,  # specific INS for get_app_and_version
                                     p1=P1.P1_START,
                                     p2=P2.P2_LAST,
                                     data=b"")


    def get_version(self) -> RAPDU:
        return self.backend.exchange(cla=CLA,
                                     ins=InsType.GET_VERSION,
                                     p1=P1.P1_START,
                                     p2=P2.P2_LAST,
                                     data=b"")


    def get_app_name(self) -> RAPDU:
        return self.backend.exchange(cla=CLA,
                                     ins=InsType.GET_APP_NAME,
                                     p1=P1.P1_START,
                                     p2=P2.P2_LAST,
                                     data=b"")


    def get_public_key(self, path: str) -> RAPDU:
        return self.backend.exchange(cla=CLA,
                                     ins=InsType.GET_PUBLIC_KEY,
                                     p1=P1.P1_START,
                                     p2=P2.P2_LAST,
                                     data=pack_derivation_path(path))


    @contextmanager
    def get_public_key_with_confirmation(self, path: str) -> Generator[None, None, None]:
        with self.backend.exchange_async(cla=CLA,
                                         ins=InsType.GET_PUBLIC_KEY,
                                         p1=P1.P1_CONFIRM,
                                         p2=P2.P2_LAST,
                                         data=pack_derivation_path(path)) as response:
            yield response


    @contextmanager
    def sign_tx(self, path: str, transaction: bytes,
                token_metadata: Optional[bytes] = None,
                contact: Optional[bytes] = None,
                trusted_name: Optional[Callable[[bytes], bytes]] = None) -> Generator[None, None, None]:
        if contact is not None and trusted_name is not None:
            raise ValueError("Supply a personal contact or an issuer name, not both")
        self.backend.exchange(cla=CLA,
                              ins=InsType.SIGN_TX,
                              p1=0x00,
                              p2=0x00,
                              data=pack_derivation_path(path))
        if token_metadata is not None:
            self.backend.exchange(cla=CLA, ins=InsType.PROVIDE_TOKEN_METADATA,
                                  p1=0, p2=0, data=token_metadata)
        if contact is not None:
            self.backend.exchange(cla=CLA, ins=InsType.PROVIDE_CONTACT, p1=0, p2=0, data=contact)
        if trusted_name is not None:
            challenge = self.get_name_challenge()
            self.provide_trusted_name(trusted_name(challenge))
        messages = split_message(transaction, MAX_APDU_LEN)
        # idx: int = P1.P1_START + 1

        for msg in messages[:-1]:
            self.backend.exchange(cla=CLA,
                                  ins=InsType.SIGN_TX,
                                  p1=0x01,
                                  p2=0x00,
                                  data=msg)
            # idx += 1

        with self.backend.exchange_async(cla=CLA,
                                         ins=InsType.SIGN_TX,
                                         p1=0x02,
                                         p2=0x00,
                                         data=messages[-1]) as response:
            yield response

    @contextmanager
    def register_contact(self, body: bytes) -> Generator[None, None, None]:
        """Require on-device approval before returning a reusable contact proof."""
        with self.backend.exchange_async(cla=CLA, ins=InsType.REGISTER_CONTACT,
                                         p1=0, p2=0, data=body) as response:
            yield response

    def get_name_challenge(self) -> bytes:
        """Request a fresh challenge after SIGN_TX path, before transaction bytes."""
        return self.backend.exchange(cla=CLA, ins=InsType.GET_NAME_CHALLENGE,
                                     p1=0, p2=0, data=b"").data

    def provide_trusted_name(self, payload: bytes) -> RAPDU:
        """Authenticate a QNS attestation bound to the current session challenge."""
        return self.backend.exchange(cla=CLA, ins=InsType.PROVIDE_TRUSTED_NAME,
                                     p1=0, p2=0, data=payload)

    def get_async_response(self) -> Optional[RAPDU]:
        return self.backend.last_async_response
