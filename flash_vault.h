#ifndef FLASH_VAULT_H
#define FLASH_VAULT_H
#include "stm32h5xx_hal.h"
#define VAULT_NUM_SLOTS 8
#define VAULT_MAX_DATA_LEN 64
#define VAULT_FLASH_START_ADDR 0x0800E000U //the start address of sector 7
#define VAULT_FLASH_SECTOR     FLASH_SECTOR_7 //the definition that understands HAL
#define RECORD_MAGIC_VALID 0xa5A55ADAU //the magic header that validates if the slot has valid data

/* define the struct with starting address that divides with 16
 also padding is added (13 bytes in total) to be divided by 16

 *
 * */
typedef struct __attribute__((aligned(16))){
	uint32_t magic;
	uint8_t slot_id;
	uint8_t padding1[3]; //3 bytes padding
	uint32_t nonce[4]; //96 bit IV by RNG
	uint8_t auth_tag[16]; //128 bit AES-GCM tag
	uint16_t real_length;
    uint16_t payload_length;
    uint8_t padding2[4];//padding to fill the remaining 10 bytes
    uint8_t ciphertext[VAULT_MAX_DATA_LEN];
} Vault_Record_t;

//defining the functions
HAL_StatusTypeDef Vault_eraseAll(void);
HAL_StatusTypeDef Vault_writeRecord(Vault_Record_t *vault_record,uint8_t slot_id);
HAL_StatusTypeDef Vault_readRecord(Vault_Record_t *vault_record,uint8_t slot_id);
HAL_StatusTypeDef Vault_eraseRecord(uint8_t slot_id);
int8_t           Vault_FindNextFreeSlot(void);
#endif
