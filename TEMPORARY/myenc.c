#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#define RW_BUFFER_SIZE 32


int encrypt_file_using_key(FILE *inputfile, FILE *outputfile, unsigned char *key, unsigned char *vector, unsigned char *algorithm, unsigned char *mode, int keylength) {

    fseek(inputfile, 0, SEEK_END);
    int filesize = ftell(inputfile);
    rewind(inputfile);

    unsigned char *plaintext_buffer = (unsigned char *) malloc(filesize);
    unsigned char *ciphertext_buffer = (unsigned char *) malloc(filesize + EVP_MAX_BLOCK_LENGTH);

    EVP_CIPHER_CTX *encryption_context = EVP_CIPHER_CTX_new();

    // select cipher
    if (strcmp(algorithm, "aes") == 0) {

        if (strcmp(mode, "ctr") == 0) {
            if (keylength == 32)
                EVP_EncryptInit_ex(encryption_context, EVP_aes_256_ctr(), NULL, key, vector);
            else
                EVP_EncryptInit_ex(encryption_context, EVP_aes_128_ctr(), NULL, key, vector);
        }
        else if (strcmp(mode, "gcm") == 0) {
            if (keylength == 32)
                EVP_EncryptInit_ex(encryption_context, EVP_aes_256_gcm(), NULL, key, vector);
            else
                EVP_EncryptInit_ex(encryption_context, EVP_aes_128_gcm(), NULL, key, vector);
        }

    }
    else if (strcmp(algorithm, "3des") == 0) {
        EVP_EncryptInit_ex(encryption_context, EVP_des_ede3_cbc(), NULL, key, vector);
    }

    // actual enc
    int output_length = 0;
    while (fread(plaintext_buffer, 1, filesize, inputfile) > 0) {
        EVP_EncryptUpdate(encryption_context, ciphertext_buffer, &output_length, plaintext_buffer, filesize);
        fwrite(ciphertext_buffer, 1, output_length, outputfile);
    }
    EVP_EncryptFinal_ex(encryption_context, ciphertext_buffer, &output_length);

    fwrite(ciphertext_buffer, 1, output_length, outputfile);

    if (strcmp(mode, "gcm") == 0) {

        unsigned char tag[16];
        EVP_CIPHER_CTX_ctrl(encryption_context, EVP_CTRL_GCM_GET_TAG, 16, tag);

        printf("\nAuthentication Tag: ");
        for (int i = 0; i < 16; i++) {
            printf("%02x", tag[i]);
        }

        fwrite(tag, 1, 16, outputfile);
    }

    // free
    EVP_CIPHER_CTX_free(encryption_context);
    fclose(inputfile);
    fclose(outputfile);

    return 0;
}


int decrypt_file_using_key(FILE *inputfile, FILE *outputfile, unsigned char *key, unsigned char *vector, unsigned char *algorithm, unsigned char *mode, int keylength) {

    fseek(inputfile, 0, SEEK_END);
    int filesize = ftell(inputfile) - 24;
    fseek(inputfile, 24, SEEK_SET);

    if (strcmp(mode, "gcm") == 0) {
        filesize = filesize - 16;
    }


    EVP_CIPHER_CTX *decryption_context = EVP_CIPHER_CTX_new();

    if (strcmp(algorithm, "aes") == 0) {
        if (strcmp(mode, "ctr") == 0) {
            if (keylength == 32) {
                EVP_DecryptInit_ex(decryption_context, EVP_aes_256_ctr(), NULL, key, vector);
            }
            else {
                EVP_DecryptInit_ex(decryption_context, EVP_aes_128_ctr(), NULL, key, vector);
            }
        }
        else if (strcmp(mode, "gcm") == 0) {
            if (keylength == 32) {
                EVP_DecryptInit_ex(decryption_context, EVP_aes_256_gcm(), NULL, key, vector);
            }
            else {
                EVP_DecryptInit_ex(decryption_context, EVP_aes_128_gcm(), NULL, key, vector);
            }
        }

    }
    else if (strcmp(algorithm, "3des") == 0) {
        EVP_DecryptInit_ex(decryption_context, EVP_des_ede3_cbc(), NULL, key, vector);
    }

    // actual dec

    if (strcmp(mode, "gcm") == 0) {

        filesize = filesize - 16;
        unsigned char *plaintext_buffer = (unsigned char *) malloc(filesize);
        unsigned char *ciphertext_buffer = (unsigned char *) malloc(filesize + EVP_MAX_BLOCK_LENGTH);

        int output_length =0;
        while (fread(ciphertext_buffer, 1, filesize, inputfile) > 0) {
            EVP_DecryptUpdate(decryption_context, plaintext_buffer, &output_length, ciphertext_buffer, filesize);
            fwrite(plaintext_buffer, 1, output_length, outputfile);
        }

        unsigned char tag[16];
        fread(tag, 1, 16, inputfile);

        printf("\nAuthentication Tag (Retrieved): ");
        for (int i = 0; i < 16; i++) {
            printf("%02x", tag[i]);
        }

        EVP_CIPHER_CTX_ctrl(decryption_context, EVP_CTRL_GCM_SET_TAG, 16, tag);

        int result = EVP_DecryptFinal_ex(decryption_context, plaintext_buffer, &output_length);

        char error_message[50] = "Decryption Failed due to wrong GCM tag";

        if (result == 0) {
            fwrite(error_message, 1, 50, outputfile);
        }
    }
    else {
        unsigned char *plaintext_buffer = (unsigned char *) malloc(filesize);
        unsigned char *ciphertext_buffer = (unsigned char *) malloc(filesize + EVP_MAX_BLOCK_LENGTH);

        int output_length =0;
        while (fread(ciphertext_buffer, 1, filesize, inputfile) > 0) {
            EVP_DecryptUpdate(decryption_context, plaintext_buffer, &output_length, ciphertext_buffer, filesize);
            fwrite(plaintext_buffer, 1, output_length, outputfile);
        }

        EVP_DecryptFinal_ex(decryption_context, plaintext_buffer, &output_length);
        fwrite(plaintext_buffer, 1, output_length, outputfile);
    }

    // free
    EVP_CIPHER_CTX_free(decryption_context);

    fclose(inputfile);
    fclose(outputfile);

    return 0;
}



// salt, vector, key
int get_encryption_svk(unsigned char *passphrase, unsigned char *passphrase_salt, unsigned char *vector, unsigned char *derived_key,int keysize) {

    PKCS5_PBKDF2_HMAC(passphrase, strlen(passphrase), passphrase_salt, sizeof(passphrase_salt),100000, EVP_sha256(),keysize, derived_key);

    return 0;
}

int main(int args, char **argv) {

    char *endptr;
    long keySizeLong = strtol(argv[4], &endptr, 10);

    char *oper = argv[1];
    char *algo = argv[2];
    char *mode = argv[3];
    int keysize = keySizeLong / 8;
    char *input = argv[5];
    char *output = argv[6];

    char *passphrase;
    printf("Passphrase: ");
    scanf("%s", passphrase);

    unsigned char passphrase_salt[8] = "12345678";
    unsigned char initialization_vector[16] = "9876547812345678";
    unsigned char derived_key[keysize];

    // RAND_bytes(passphrase_salt, 8);
    // RAND_bytes(initialization_vector, 16);

    FILE *inputfile = fopen(input, "rb");
    FILE *outputfile = fopen(output, "wb");

    if (strcmp(oper, "enc") == 0) {
        fwrite(passphrase_salt, 1, 8, outputfile);
        fwrite(initialization_vector, 1, 16, outputfile);
    }
    else {
        fread(passphrase_salt, 1, 8, inputfile);
        fread(initialization_vector, 1, 16, inputfile);
    }


    get_encryption_svk(passphrase, passphrase_salt, initialization_vector, derived_key, keysize);

    printf("\n-----Derived key: ");
    for (int i = 0; i < keysize; i++) {
        printf("%02x", derived_key[i]);
    }
    printf("\n");
    printf("Passphrase Salt: ");
    for (int i = 0; i < 8; i++) {
        printf("%02x", passphrase_salt[i]);
    }
    printf("\n");
    printf("IV: ");
    for (int i = 0; i < 16; i++) {
        printf("%02x", initialization_vector[i]);
    }
    printf("\n-----");

    if (strcmp(oper, "enc") == 0) {
        encrypt_file_using_key(inputfile, outputfile, derived_key, initialization_vector, algo, mode, keysize);
        printf("Successfully encrypted to %s (%s-%d-%s)", output, algo, keysize, mode);
    }
    else {
        decrypt_file_using_key(inputfile, outputfile, derived_key, initialization_vector, algo, mode, keysize);
        printf("Successfully decrypted to %s (%s-%d-%s)", output, algo, keysize, mode);
    }

    return 0;
}