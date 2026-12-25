#include <stdio.h>
#include <stdlib.h>

// Function to convert a single hex digit to its ASCII representation
char hex_to_ascii(char hex) {
    if (hex >= '0' && hex <= '9') {
        return hex - '0';
    } else if (hex >= 'a' && hex <= 'f') {
        return hex - 'a' + 10;
    } else if (hex >= 'A' && hex <= 'F') {
        return hex - 'A' + 10;
    } else {
        return -1; // Invalid hex digit
    }
}

// Function to convert a pair of hex digits to a single ASCII character
char hex_pair_to_char(char high, char low) {
    char high_val = hex_to_ascii(high);
    char low_val = hex_to_ascii(low);
    if (high_val == -1 || low_val == -1) {
        return -1; // Invalid hex digit pair
    }
    return (high_val << 4) | low_val;
}

int main(int argc, char *argv[]) {
    if (argc != 3) {
        printf("Usage: %s <input_hex_file> <output_ascii_file>\n", argv[0]);
        return 1;
    }

    FILE *input_file = fopen(argv[1], "r");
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

    char high, low;
    while (fscanf(input_file, "%1c%1c", &high, &low) == 2) {
        char ascii_char = hex_pair_to_char(high, low);
        fputc(ascii_char, output_file);
    }

    fclose(input_file);
    fclose(output_file);

    printf("text file successfully converted to hex file.\n");
    return 0;
}
