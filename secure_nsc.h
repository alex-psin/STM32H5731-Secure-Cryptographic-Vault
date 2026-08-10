#ifndef SECURE_NSC_H
#define SECURE_NSC_H

#include <stdint.h>
#include "stm32h5xx_hal.h"
#include "flash_vault.h"

/* defining the functions (NSC) */
uint32_t SECURE_GetSecretData(uint32_t input_param);
HAL_StatusTypeDef SECURE_Vault_WriteRecord(Vault_Record_t *record, uint8_t slot_id);
HAL_StatusTypeDef SECURE_Vault_Encrypt_Payload(uint8_t *plaintext, Vault_Record_t *record);
HAL_StatusTypeDef SECURE_Vault_Decrypt(uint8_t *output_plaintext, Vault_Record_t *record);
int8_t            SECURE_Vault_FindNextFreeSlot(void);
HAL_StatusTypeDef SECURE_Vault_readRecord(Vault_Record_t *record, uint8_t slot_id);

#endif /* SECURE_NSC_H */
