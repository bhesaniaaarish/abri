// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

/*
 * seal_open.c: seal a record to a recipient and open it, for the Compact and Default profiles,
 * then show that a flipped byte is refused; then seal with a content signature (an identity's
 * operational composite, and an authority-composite key with SLH-DSA) and open only when one of
 * the expected signers made it, and show that an installed relationship is never replaced
 * silently and that abri_open_ex reports what authenticated the data. Build and run (from the workspace root, after
 * "cargo build --release -p abri-ffi"):
 *
 *   cc -std=c99 -Icrates/abri-ffi/include crates/abri-ffi/examples/c/seal_open.c \
 *      target/release/libabri_ffi.a -lpthread -ldl -lm -o seal_open && ./seal_open
 */

#include <stdio.h>
#include <string.h>

#include "abri.h"

#define CHECK(call)                                                                        \
    do {                                                                                   \
        int rc_ = (call);                                                                  \
        if (rc_ != ABRI_OK) {                                                              \
            fprintf(stderr, "%s failed (%d): %s\n", #call, rc_, abri_last_error_message()); \
            return 1;                                                                      \
        }                                                                                  \
    } while (0)

static int round_trip(const abri_engine *engine, int profile, const char *intent,
                      const char *name, int with_secret)
{
    const char *message = "482913";
    abri_identity *bank = NULL;
    abri_buffer pub = {NULL, 0}, secret = {NULL, 0}, peer = {NULL, 0};
    abri_buffer envelope = {NULL, 0}, plain = {NULL, 0}, bad = {NULL, 0};
    abri_opened opened;
    int flags;

    CHECK(abri_identity_generate(profile, (const uint8_t *)name, strlen(name), &bank));
    CHECK(abri_identity_public(engine, bank, &pub));
    if (with_secret) {
        /* Dual control or a separate channel delivers the secret; never public-key transport. */
        CHECK(abri_secret_generate(&secret));
        CHECK(abri_identity_install_secret(bank, "payer-app", secret.ptr, secret.len, 0, NULL, 0));
        CHECK(abri_peer_attach_secret(pub.ptr, pub.len, secret.ptr, secret.len, &peer));
    }
    {
        const abri_buffer *use = with_secret ? &peer : &pub;
        abri_slice peers[1];
        peers[0].ptr = use->ptr;
        peers[0].len = use->len;
        CHECK(abri_seal(engine, peers, 1, intent, (const uint8_t *)message, strlen(message),
                        NULL, 0, &envelope));
    }
    /* The receiver names the intent it expects; first contact only where it is acceptable. */
    flags = with_secret ? 0 : ABRI_OPEN_ALLOW_FIRST_CONTACT;
    CHECK(abri_open_ex(engine, bank, envelope.ptr, envelope.len, NULL, 0, intent, flags, &plain,
                       &opened));
    if (plain.len != strlen(message) || memcmp(plain.ptr, message, plain.len) != 0) {
        fprintf(stderr, "plaintext mismatch\n");
        return 1;
    }
    /* The opened context tells first-contact data from provisioned traffic. */
    if (opened.first_contact != (with_secret ? 0 : 1) || opened.has_relationship != with_secret ||
        strcmp(opened.intent, intent) != 0 ||
        (with_secret && strcmp(opened.peer, "payer-app") != 0)) {
        fprintf(stderr, "opened context mismatch\n");
        return 1;
    }
    printf("%-8s sealed %zu bytes into %zu bytes and opened them again (%s)\n", intent,
           strlen(message), envelope.len,
           opened.first_contact ? "first contact" : opened.peer);

    /* Tamper: flip one byte in the middle; open must fail and leave the output empty. */
    CHECK(abri_open(engine, bank, envelope.ptr, envelope.len, NULL, 0, intent, flags,
                    &bad)); /* untouched */
    abri_buffer_free(&bad);
    envelope.ptr[envelope.len / 2] ^= 1;
    {
        int rc = abri_open(engine, bank, envelope.ptr, envelope.len, NULL, 0, intent, flags, &bad);
        if (rc == ABRI_OK || bad.ptr != NULL || bad.len != 0) {
            fprintf(stderr, "a tampered envelope was accepted\n");
            return 1;
        }
        printf("         tampered envelope refused (%d): %s\n", rc, abri_last_error_message());
    }

    abri_buffer_free(&plain);
    abri_buffer_free(&envelope);
    abri_buffer_free(&peer);
    abri_buffer_free(&secret);
    abri_buffer_free(&pub);
    abri_identity_free(bank);
    return 0;
}

static int signed_round_trip(const abri_engine *plain_engine, const char *store_path)
{
    abri_engine *engine = NULL;
    const char *message = "715204";
    abri_identity *bank = NULL, *payer = NULL, *stranger = NULL;
    abri_buffer bank_pub = {NULL, 0}, secret = {NULL, 0}, peer = {NULL, 0};
    abri_buffer payer_pub = {NULL, 0}, stranger_pub = {NULL, 0};
    abri_buffer key = {NULL, 0}, key_pub = {NULL, 0};
    abri_buffer envelope = {NULL, 0}, plain = {NULL, 0}, signer = {NULL, 0};
    abri_slice peers[1], signers[1];
    int rc;

    CHECK(abri_identity_generate(ABRI_PROFILE_COMPACT, (const uint8_t *)"bank", 4, &bank));
    CHECK(abri_identity_generate(ABRI_PROFILE_COMPACT, (const uint8_t *)"payer", 5, &payer));
    CHECK(abri_identity_generate(ABRI_PROFILE_COMPACT, (const uint8_t *)"stranger", 8, &stranger));
    /* payment-otp is single-use: its records open only on an engine with a durable store keyed
     * by the receiving identity. */
    CHECK(abri_engine_new_with_record_store(bank, store_path, 0, &engine));
    CHECK(abri_identity_public(plain_engine, bank, &bank_pub));
    CHECK(abri_identity_public(engine, payer, &payer_pub));
    CHECK(abri_identity_public(engine, stranger, &stranger_pub));
    CHECK(abri_secret_generate(&secret));
    CHECK(abri_identity_install_secret(bank, "payer", secret.ptr, secret.len, 0, NULL, 0));
    /* Installing the same relationship again is refused; replacing it needs its check value. */
    rc = abri_identity_install_secret(bank, "payer", secret.ptr, secret.len, 0, NULL, 0);
    if (rc != ABRI_ERR_POLICY) {
        fprintf(stderr, "an installed relationship was replaced silently\n");
        return 1;
    }
    {
        uint8_t kcv[ABRI_CHECK_VALUE_LEN];
        CHECK(abri_secret_check_value(secret.ptr, secret.len, kcv, sizeof kcv));
        CHECK(abri_identity_install_secret(bank, "payer", secret.ptr, secret.len,
                                           ABRI_INSTALL_REPLACE, kcv, sizeof kcv));
    }
    printf("install  a second install of one relationship refused (%d); replaced with its check "
           "value\n", rc);
    CHECK(abri_peer_attach_secret(bank_pub.ptr, bank_pub.len, secret.ptr, secret.len, &peer));
    peers[0].ptr = peer.ptr;
    peers[0].len = peer.len;

    /* Operational signature by the payer; the bank requires the payer as signer. */
    CHECK(abri_seal_signed(engine, payer, peers, 1, "payment-otp", (const uint8_t *)message,
                           strlen(message), NULL, 0, &envelope));
    signers[0].ptr = payer_pub.ptr;
    signers[0].len = payer_pub.len;
    CHECK(abri_open_signed(engine, bank, envelope.ptr, envelope.len, NULL, 0, "payment-otp", 0,
                           signers, 1, &plain, &signer));
    if (plain.len != strlen(message) || memcmp(plain.ptr, message, plain.len) != 0 ||
        signer.len != ABRI_SIGNER_FINGERPRINT_LEN) {
        fprintf(stderr, "signed open mismatch\n");
        return 1;
    }
    printf("signed   opened the payer's signed envelope (%zu bytes)\n", envelope.len);
    abri_buffer_free(&plain);
    abri_buffer_free(&signer);

    /* Another expected signer: refused like every other opening failure. */
    signers[0].ptr = stranger_pub.ptr;
    signers[0].len = stranger_pub.len;
    rc = abri_open_signed(engine, bank, envelope.ptr, envelope.len, NULL, 0, "payment-otp", 0,
                          signers, 1, &plain, &signer);
    if (rc == ABRI_OK || plain.ptr != NULL || signer.ptr != NULL) {
        fprintf(stderr, "an unexpected signer was accepted\n");
        return 1;
    }
    printf("         another signer refused (%d)\n", rc);
    abri_buffer_free(&envelope);

    /* Authority-composite signature (ML-DSA, SLH-DSA and ECDSA P-384). */
    CHECK(abri_authority_generate(ABRI_PROFILE_COMPACT, &key));
    CHECK(abri_authority_public(key.ptr, key.len, &key_pub));
    CHECK(abri_seal_authority_signed(engine, key.ptr, key.len, peers, 1, "payment-otp",
                                     (const uint8_t *)message, strlen(message), NULL, 0,
                                     &envelope));
    signers[0].ptr = key_pub.ptr;
    signers[0].len = key_pub.len;
    {
        abri_opened opened;
        CHECK(abri_open_signed_ex(engine, bank, envelope.ptr, envelope.len, NULL, 0,
                                  "payment-otp", 0, signers, 1, &plain, &opened));
        if (opened.has_signer != 1 || strcmp(opened.peer, "payer") != 0) {
            fprintf(stderr, "signed opened context mismatch\n");
            return 1;
        }
    }
    printf("authority opened an envelope signed with SLH-DSA (%zu bytes)\n", envelope.len);

    abri_buffer_free(&plain);
    abri_buffer_free(&signer);
    abri_buffer_free(&envelope);
    abri_buffer_free(&key_pub);
    abri_buffer_free(&key);
    abri_buffer_free(&peer);
    abri_buffer_free(&secret);
    abri_buffer_free(&stranger_pub);
    abri_buffer_free(&payer_pub);
    abri_buffer_free(&bank_pub);
    abri_engine_free(engine);
    abri_identity_free(stranger);
    abri_identity_free(payer);
    abri_identity_free(bank);
    return 0;
}

int main(int argc, char **argv)
{
    abri_engine *engine = NULL;
    if (argc != 2) {
        fprintf(stderr, "usage: seal_open <record replay store file>\n");
        return 2;
    }
    printf("abri %s\n", abri_version());
    CHECK(abri_engine_new(&engine));
    if (round_trip(engine, ABRI_PROFILE_COMPACT, "compact", "beneficiary-bank", 0) != 0) {
        return 1;
    }
    if (round_trip(engine, ABRI_PROFILE_DEFAULT, "default", "beneficiary-bank", 1) != 0) {
        return 1;
    }
    if (signed_round_trip(engine, argv[1]) != 0) {
        return 1;
    }
    abri_engine_free(engine);
    printf("done\n");
    return 0;
}
