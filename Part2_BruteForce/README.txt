Brute Force Attack of Encryption Algorithm

The script 'brute_force_encryption.py' executes the brute force algorithm on ciphertext written in file. The aim is to get find the key and the corresponding plaintext of given ciphertext.

Dependencies:
-python3
-words.txt file (must be kept in project folder "./")

--------------------------------

1. Keep all encrypted files that to be decrypted by algorithm in './encrypted_files/'
2. To start the execution, run 'python brute_force_encryption.py'

Above will iterate over the files in './encrypted_files/' folder and tries all possible key combination to get meaningful plaintext

3. The filename would be displayed, and iteratively it will decrypt all the files in the folder.
4. Once the key is found, the corresponding meaningful plaintext with correct transposition of ciphertext will be shown. (with time taken to decrypt the text)
5. Decryption output for each trasposition and ciphertext is extracted in file named as 'inpputfilename_decrypted.txt'.

Thank you :)