# First-C-Project
Simple C Decrypt Tools,please point out its deficiency.
#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <math.h>
#define MAX_TEXT_LENGTH 4096
#define MAX_KEY_LENGTH 256
#define ALPHABET_SIZE 26

// 函数声明
void print_menu();
void caesar_decrypt();
void vigenere_decrypt();
void base64_decrypt();
void xor_decrypt();
void substitution_decrypt();
void frequency_analysis();

// 辅助函数声明
int is_base64(char c);
char* base64_decode(const char* input);
void rot_n_decrypt(const char* ciphertext, int shift, char* plaintext);
void vigenere_decrypt_text(const char* ciphertext, const char* key, char* plaintext);
void xor_decrypt_text(const char* ciphertext, const char* key, char* plaintext);
void print_frequency_analysis(const char* text);
void to_lower_case(char* str);  

// 全局变量
int verbase_mode = 0;

int main() {
	int choice;
	printf("================================\n");
	printf("            解密工具 Version:1.0\n");
	printf("================================\n");
	do {
		print_menu();  // 打印菜单
		printf("请选择1-9\n");
		if (scanf("%d", &choice) != 1) {
			printf("输入格式错误，请重新输入!\n");
			while (getchar() != '\n');  // 清空输入缓冲区
			continue;
		}
		switch (choice) {
		case 1:
			caesar_decrypt();
			break;
		case 2:
			vigenere_decrypt();  
			break;
		case 3:
			base64_decrypt();
			break;
		case 4:
			xor_decrypt();
			break;
		case 5:
			substitution_decrypt();
			break;
		case 6:
			frequency_analysis();
			break;
		case 7:
			printf("程序信息：简单解密工具\n");
			printf("version:1.0\n");
			printf("开发者：网络空间安全253班苏磊\n");
			printf("学号：8007125076\n");
			break;
		case 8:
			printf("使用说明\n");
			printf("1. 凯撒密码解密：使用指定的移位值进行凯撒解密\n");
			printf("2. 维吉尼亚密码解密：使用密钥进行维吉尼亚解密\n");
			printf("3. Base64解密：解密使用Base64编码的文本\n");
			printf("4. XOR解密：使用密钥对加密的XOR文本进行解密\n");
			printf("5. 替换密码解密：使用替换表进行替换解密\n");
			printf("6. 频率分析：对文本中字母的出现频率进行分析\n");
			printf("使用提示：请根据需求选择对应功能\n");
			break;
		case 0:
			printf("退出程序\n");
			break;
		default:
			printf("无效选择，请重新输入!");
		}
	} while (choice != 0);
	return 0;
}

// 打印菜单
void print_menu() {
	printf("菜单\n"); 
	printf("程序名称：简单解密工具\n");
	printf("版本号1.0\n");
	printf("版权声明：NCU软件学院\n");
	printf("1. 凯撒密码解密\n");
	printf("2. 维吉尼亚密码解密\n");
	printf("3. Base64解密\n");
	printf("4. XOR解密\n");
	printf("5. 替换密码解密\n");
	printf("6. 频率分析\n");
	printf("7. 关于\n");  
	printf("8. 帮助\n");
	printf("0. 退出程序\n");
}

// 凯撒密码解密
void caesar_decrypt() {
	char ciphertext[MAX_TEXT_LENGTH];
	char plaintext[MAX_TEXT_LENGTH];
	int shift;
	printf("请输入密文：");
	getchar();  // 吸收前面的回车
	fgets(ciphertext, MAX_TEXT_LENGTH, stdin);
	ciphertext[strcspn(ciphertext, "\n")] = 0;  // 去除换行符
	printf("请输入移位值(0-25)：");
	scanf("%d", &shift);
	if (shift < 0 || shift > 25) {  
		printf("移位值必须在0-25之间!\n");  // 移位值验证
		return;
	}
	rot_n_decrypt(ciphertext, shift, plaintext);
	printf("解密结果：%s\n", plaintext);
}

// rot_n解密实现
void rot_n_decrypt(const char* ciphertext, int shift, char* plaintext) {
	int i = 0;
	char ch;
	while (ciphertext[i] != '\0') {  // 遍历密文
		ch = ciphertext[i];
		if (isalpha(ch)) {  // 判断是否为字母
			char base = isupper(ch) ? 'A' : 'a';  // 确定基准字母
			plaintext[i] = (ch - base - shift + 26) % 26 + base;  // 凯撒解密公式
		}
		else {
			plaintext[i] = ch;  // 非字母不处理
		}
		i++;
	}
	plaintext[i] = '\0';
}

// 维吉尼亚密码解密
void vigenere_decrypt() {
	char ciphertext[MAX_TEXT_LENGTH];  // 密文缓冲区
	char key[MAX_KEY_LENGTH];  // 密钥缓冲区
	char plaintext[MAX_TEXT_LENGTH];  
	printf("请输入密文：");
	getchar();  // 吸收前面的回车
	fgets(ciphertext, MAX_TEXT_LENGTH, stdin);
	ciphertext[strcspn(ciphertext, "\n")] = 0;  // 去除换行符

	printf("请输入密钥：");  
	fgets(key, MAX_KEY_LENGTH, stdin);
	key[strcspn(key, "\n")] = 0;  // 去除密钥中的换行符

	if (strlen(key) == 0) {
		printf("密钥不能为空!\n");
		return;
	}
	vigenere_decrypt_text(ciphertext, key, plaintext);
	printf("解密结果：%s\n", plaintext);
}

// 维吉尼亚解密实现
void vigenere_decrypt_text(const char* ciphertext, const char* key, char* plaintext) {
	int i, j = 0;  // i：密文索引，j：密钥索引
	int key_len = strlen(key);  // 密钥长度
	for (i = 0; ciphertext[i] != 0; i++) {  // 遍历密文
		char ch = ciphertext[i];
		if (isalpha(ch)) {  // 只处理字母
			char base = isupper(ch) ? 'A' : 'a';
			char key_char = key[j % key_len];
			int key_shift = toupper(key_char) - 'A';  // 计算密钥移位值
			plaintext[i] = (ch - base - key_shift + 26) % 26 + base;  // 维吉尼亚解密公式
			j++;
		}
		else {
			plaintext[i] = ch;  // 非字母直接保留
		}
	}
	plaintext[i] = '\0';
}

// Base64解密
void base64_decrypt() {
	char base64_text[MAX_TEXT_LENGTH];
	printf("请输入Base64编码文本：");
	getchar();  // 吸收前面的回车
	fgets(base64_text, MAX_TEXT_LENGTH, stdin);
	base64_text[strcspn(base64_text, "\n")] = 0;  // 去除换行符

	// 验证是否为有效Base64字符
	for (int i = 0; base64_text[i] != '\0'; i++) {
		if (!is_base64(base64_text[i]) && base64_text[i] != '=') {
			printf("输入不是有效的Base64字符串\n");
			return;
		}
	}
	char* decoded = base64_decode(base64_text);
	if (decoded) {
		printf("解密结果：%s\n", decoded);
		free(decoded);  // 释放内存
	}
	else {
		printf("Base64解密失败!\n");
	}
}

// 判断是否为Base64字符
int is_base64(char c) {
	return (isalnum(c) || c == '+' || c == '/');
}

// Base64解密实现
char* base64_decode(const char* input) {
	const char base64_chars[] = "ABCDEFGHIJKLMNOPQRSUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	int input_len = strlen(input);
	int i = 0, j = 0;
	int in_ = 0;
	unsigned char char_array_4[4], char_array_3[3];
	char* output = malloc((input_len * 3) / 4 + 1);  // 分配输出缓冲区
	if (!output) return NULL;

	while (input_len-- && input[in_] != '=' && is_base64(input[in_])) {
		char_array_4[i++] = input[in_];
		in_++;
		if (i == 4) {
			for (i = 0; i < 4; i++) {
				char_array_4[i] = strchr(base64_chars, char_array_4[i]) - base64_chars;
			}
			// 计算解密后的字符
			char_array_3[0] = (char_array_4[0] << 2) + ((char_array_4[1] & 0x30) >> 4);
			char_array_3[1] = ((char_array_4[1] & 0xf) << 4) + ((char_array_4[2] & 0x3c) >> 2);
			char_array_3[2] = ((char_array_4[2] & 0x3) << 6) + char_array_4[3];

			for (i = 0; i < 3; i++) { 
				output[j++] = char_array_3[i];
			}
			i = 0;
		}
	}

	if (i) {
		for (int k = i; k < 4; k++) {
			char_array_4[k] = 0;
		}
		for (int k = 0; k < 4; k++) {
			char_array_4[k] = strchr(base64_chars, char_array_4[k]) - base64_chars;
		}
		// 修正位运算括号
		char_array_3[0] = (char_array_4[0] << 2) + ((char_array_4[1] & 0x30) >> 4);
		char_array_3[1] = ((char_array_4[1] & 0xf) << 4) + ((char_array_4[2] & 0x3c) >> 2);
		char_array_3[2] = ((char_array_4[2] & 0x3) << 6) + char_array_4[3];

		for (int k = 0; k < i - 1; k++) {
			output[j++] = char_array_3[k];
		}
	}
	output[j] = '\0';
	return output;
}

// XOR解密
void xor_decrypt() {
	char ciphertext[MAX_TEXT_LENGTH];
	char key[MAX_KEY_LENGTH];
	char plaintext[MAX_TEXT_LENGTH];
	int use_hex = 0;
	printf("输入格式：1.ASCII文本 2.十六进制文本：");
	scanf("%d", &use_hex);
	getchar();  // 吸收回车

	if (use_hex == 2) {
		printf("请输入十六进制密文(无需0x前缀)：");
		char hex_input[MAX_TEXT_LENGTH * 2];
		fgets(hex_input, MAX_TEXT_LENGTH * 2, stdin);
		hex_input[strcspn(hex_input, "\n")] = 0;

		// 十六进制转二进制
		int len = strlen(hex_input);
		if (len % 2 != 0) {
			printf("十六进制字符串长度必须为偶数\n");
			return;
		}
		for (int i = 0; i < len; i += 2) {
			char hex_byte[3] = { hex_input[i], hex_input[i + 1], '\0' };
			ciphertext[i / 2] = (char)strtol(hex_byte, NULL, 16);
		}
		ciphertext[len / 2] = '\0';
	}
	else {
		printf("请输入密文：");
		fgets(ciphertext, MAX_TEXT_LENGTH, stdin);
		ciphertext[strcspn(ciphertext, "\n")] = 0;
	}

	printf("请输入密钥：");
	fgets(key, MAX_KEY_LENGTH, stdin);
	key[strcspn(key, "\n")] = 0;

	xor_decrypt_text(ciphertext, key, plaintext);
	printf("解密结果：%s\n", plaintext);  // 修正：; -> :
}

// XOR解密实现
void xor_decrypt_text(const char* ciphertext, const char* key, char* plaintext) {
	int cipher_len = strlen(ciphertext);
	int key_len = strlen(key);
	for (int i = 0; i < cipher_len; i++) {
		plaintext[i] = ciphertext[i] ^ key[i % key_len];  // XOR运算解密
	}
	plaintext[cipher_len] = '\0';
}

// 字符串转小写
void to_lower_case(char* str) {
	for (int i = 0; str[i] != '\0'; i++) {
		str[i] = tolower(str[i]);
	}
}

// 替换密码解密
void substitution_decrypt() {
	char ciphertext[MAX_TEXT_LENGTH];
	char substitution_key[ALPHABET_SIZE + 1];
	printf("请输入密文：");
	getchar();
	fgets(ciphertext, MAX_TEXT_LENGTH, stdin);
	ciphertext[strcspn(ciphertext, "\n")] = 0;

	printf("请输入替换表(26个字母，代表A-Z的对应关系)：");
	fgets(substitution_key, ALPHABET_SIZE + 1, stdin);
	substitution_key[strcspn(substitution_key, "\n")] = 0;  

	if (strlen(substitution_key) != ALPHABET_SIZE) {
		printf("替换表必须包含26个字母!\n");
		return;
	}

	// 转为小写统一处理
	to_lower_case(substitution_key);
	to_lower_case(ciphertext);

	printf("解密结果:\n");
	for (int i = 0; ciphertext[i] != '\0'; i++) {
		char ch = ciphertext[i];
		if (islower(ch)) {  
			int index = ch - 'a';
			if (index >= 0 && index < ALPHABET_SIZE) {
				printf("%c", substitution_key[index]);
			}
			else {
				printf("%c", ch);
			}
		}
		else {
			printf("%c", ch);
		}
	}
	printf("\n");
}

// 频率分析
void frequency_analysis() {
	char text[MAX_TEXT_LENGTH];
	printf("请输入要分析的文本：");
	getchar();
	fgets(text, MAX_TEXT_LENGTH, stdin);
	text[strcspn(text, "\n")] = 0;
	print_frequency_analysis(text);
}

// 打印频率分析结果
void print_frequency_analysis(const char* text) {
	int frequencies[ALPHABET_SIZE] = { 0 };
	int total_letters = 0;
	char lower_text[MAX_TEXT_LENGTH];

	// 转为小写
	strcpy(lower_text, text);
	to_lower_case(lower_text);

	// 统计字母频率
	for (int i = 0; lower_text[i] != '\0'; i++) {
		if (islower(lower_text[i])) {
			frequencies[lower_text[i] - 'a']++;
			total_letters++;
		}
	}

	printf("字母频率分析结果\n");
	printf("==============\n");

	// 按频率从高到低显示
	for (int freq = total_letters; freq > 0; freq--) {
		for (int letter = 0; letter < ALPHABET_SIZE; letter++) {
			if (frequencies[letter] == freq) {
				float percentage = (float)frequencies[letter] / total_letters * 100;
				printf("%c: %d (%.2f%%)\n", 'A' + letter, frequencies[letter], percentage);  // 增加换行
			}
		}
	}
	printf("总字母数：%d\n", total_letters);
}
