import os
import time

possible_transpositions = []

words_set = {line.strip() for line in open("words.txt", "r")}
encrypted_files_path = "./encrypted_files/"


def get_plaintext_from_key(ciphertext, key):

    result = []

    for block in ciphertext:

        plaintext = ""
        for index in range(5):
            p = 0
            q = ord(block[index]) - ord('a')
            if ((2*key[index] + 7) <= q):
                p = q - (2*key[index] + 7)
            else:
                p = 26 - (2*key[index] + 7) + q

            plaintext += chr(p + ord('a'))

        result.append(plaintext)

    return " ".join(result)


def reverse_substitution(ciphertext, file):

    file.write("\nCiphertext: " + " ".join(ciphertext) + "\n")

    start_timer = time.perf_counter()

    for a in range(1,11):
        for b in range(1,11):
            for c in range(1,11):
                for d in range(1,11):
                    for e in range(1,11):
                        key = [a,b,c,d,e]

                        possible_transpositions = get_transpositions(" ".join(ciphertext))

                        for transposition in possible_transpositions:
                            plaintext = get_plaintext_from_key(transposition.split(), key)

                            valid_plaintext = True

                            for word in plaintext.split():
                                if word in words_set:
                                    continue
                                else:
                                    valid_plaintext = False
                                    break

                            file.write("\n(ciphertext)"+transposition + "-->" + plaintext + str(key))

                            if valid_plaintext:
                                cur_time = time.perf_counter()

                                print("\nKey found: ", key, "(time: ", cur_time - start_timer ,"seconds)", "\ntext:", plaintext, "\n---")
                                file.write("\n-----\nKey found: " + str(key))
                                file.write("\n(ciphertext)"+transposition + " --> "+"(plaintext)"+plaintext + " " +str(time.perf_counter() - start_timer) + " seconds\n-----")


def shift_right(string):

    shifted_string = ""
    i = 0
    index = len(string) - 1
    while i < len(string):
        shifted_string += string[index]
        index = (index + 1) % len(string)
        i+=1

    return shifted_string


def get_transpositions(ciphertext):
    transpositions = [ciphertext]
    for index in range(4):
        new_string = []
        for word in transpositions[index].split():
            new_string.append(shift_right(word))
        transpositions.append(" ".join(new_string))

    return transpositions


for file in os.listdir(encrypted_files_path):

    print("Decrypting: ", file)

    opened_file = open(file+"_decrypted.txt", "w")
    opened_file.write("\nencrypted file: "+file)

    ciphertext = open(encrypted_files_path + file, "r").readline().strip()

    if True:
        reverse_substitution(ciphertext.split(), opened_file)

    opened_file.write("\n-------------------------\nChecked all possibilities")


