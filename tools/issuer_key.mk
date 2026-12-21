# Both authorities use the same test point, with independent build flags and
# signature domains. The argument to configure_issuer is a fixed variable prefix.
issuer_test_public_key := 046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5

define configure_issuer
ifneq ($$(value $(1)_PUBLIC_KEY),)
ifeq ($$($(1)_TEST_KEY),1)
$$(error Select either $(1)_PUBLIC_KEY or $(1)_TEST_KEY)
endif
# Lower-case the value, then strip every hex digit: anything left is not hex.
$(1)_key := $$(subst A,a,$$(subst B,b,$$(subst C,c,$$(subst D,d,$$(subst E,e,$$(subst F,f,$$(value $(1)_PUBLIC_KEY)))))))
$(1)_key_rest := $$($(1)_key)
$$(foreach c,0 1 2 3 4 5 6 7 8 9 a b c d e f,$$(eval $(1)_key_rest := $$$$(subst $$(c),,$$$$($(1)_key_rest))))
ifneq ($$($(1)_key_rest),)
$$(error $(1)_PUBLIC_KEY must contain only hex digits, without a 0x prefix)
endif
# Only hex digits remain, so the value is safe to hand to the shell.
ifneq ($$(shell printf '%s' '$$($(1)_key)' | grep -Ecx '04[0-9a-f]{128}'),1)
$$(error $(1)_PUBLIC_KEY must be 130 hex characters starting with 04 (uncompressed SEC1 P-256 key))
endif
ifeq ($$($(1)_key),$$(issuer_test_public_key))
$$(error $(1)_PUBLIC_KEY is the public test authority; use DEBUG=1 $(1)_TEST_KEY=1 instead)
endif
# Python's standard library checks coordinate ranges and the P-256 equation.
# The hex-only validation above keeps the shell argument safe.
$(1)_key_bytes := $$(shell python3 tools/token_metadata_key.py '$$($(1)_key)')
ifeq ($$($(1)_key_bytes),)
$$(error $(1)_PUBLIC_KEY validation failed; a valid P-256 point and Python 3 are required)
endif
DEFINES += $(1)_PUBLIC_KEY_BYTES=$$($(1)_key_bytes)
endif
ifeq ($$($(1)_TEST_KEY),1)
ifneq ($$(DEBUG),1)
$$(error $(1)_TEST_KEY=1 requires DEBUG=1; never use it for release builds)
endif
DEFINES += $(1)_TEST_KEY
endif
endef
