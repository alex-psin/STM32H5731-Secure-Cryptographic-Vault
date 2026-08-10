#ifndef CRYPTO_VAULT_H_
#define CRYPTO_VAULT_H_
#include "stm32h5xx_hal.h"
#include "flash_vault.h"
//deifning functions
uint32_t* Vault_GetSecureKey(void);
HAL_StatusTypeDef Vault_Encrypt_Payload(uint8_t *plaintext,Vault_Record_t *record);
HAL_StatusTypeDef Vault_InitSecureKey(void);
HAL_StatusTypeDef Vault_Decrypt(uint8_t *output_plaintext,Vault_Record_t *record);
void Vault_Region_InitTypeDef(void);
#endif
