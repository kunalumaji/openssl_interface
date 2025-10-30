Symmetric Encryption

The script 'myenc.c' executes the symmetric encryption algorithm based on the arguments given.

Dependencies:
-GCC compiler
-OpenSSL library** (essential step - mapping the headers)

Steps:

1. Keep all sample files that to be tested for encryption and decryption in same project folder i.e. './'
2. Compile the C file using following command:

 gcc -I 'path to openssl library \include' myenc.c -o myenc -lcrypto -lssl

3. Once the compilation is successful, you can now execute the executable with the following arguments

 ./myenc <oper> <alg> <keysize> <mode> <inputfile> <outputfile>
 e.g.
 ./myenc enc aes 256 ctr sample.txt sample.enc

  'sample.enc' is the final encrypted file.

 4. Similarly, for decryption change the arguments appropriately to get the valid result.

 e.g. ./myenc dec aes 256 ctr sample.enc result.txt

 Make sure to use .txt extension to final output file for decryption. (Using any other extension might not view result as expected)

Thank you :)