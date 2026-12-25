#include <stdio.h>
#include <stdlib.h>

// Function to convert a byte to a two-character hex string
void byte_to_hex(unsigned char byte, char *hex_str) {
    const char hex_digits[] = "0123456789ABCDEF";
    hex_str[0] = hex_digits[(byte >> 4) & 0xF];
    hex_str[1] = hex_digits[byte & 0xF];
    hex_str[2] = '\0';
}

int main(int argc, char *argv[]) {
    if (argc != 3) {
        printf("Usage: %s <input_file> <output_hex_file>\n", argv[0]);
        return 1;
    }

    FILE *input_file = fopen(argv[1], "rb");
    if (!input_file) {
        perror("Error opening input file");
        return 1;
    }

    FILE *output_file = fopen(argv[2], "w");
    if (!output_file) {
        perror("Error opening output file");
        fclose(input_file);
        return 1;
    }

    unsigned char buffer;
    char hex_str[3];
    while (fread(&buffer, 1, 1, input_file) == 1) {
        byte_to_hex(buffer, hex_str);
        fprintf(output_file, "%s", hex_str);
    }

    fclose(input_file);
    fclose(output_file);

    printf("hex file successfully converted to text format.\n");
    return 0;
}
