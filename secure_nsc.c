#include "main.h"
#include "crypto_vault.h"
#include "secure_nsc.h"
#include <arm_cmse.h>


__attribute__((cmse_nonsecure_entry))
uint32_t SECURE_GetSecretData(uint32_t input_param)
{
    uint32_t secure_result = input_param + 0x42;

    return secure_result;
}


__attribute__((cmse_nonsecure_entry))
HAL_StatusTypeDef SECURE_Vault_WriteRecord(
    Vault_Record_t *record,
    uint8_t slot_id)
{
    if (record == NULL)
    {
        return HAL_ERROR;
    }

    if (!cmse_check_address_range(
            (void *)record,
            sizeof(Vault_Record_t),
            CMSE_AU_NONSECURE))
    {
        return HAL_ERROR;
    }

    return Vault_writeRecord(record, slot_id);
}


__attribute__((cmse_nonsecure_entry))
HAL_StatusTypeDef SECURE_Vault_Encrypt_Payload(
    uint8_t *plaintext,
    Vault_Record_t *record)
{
    void * record_check;
    void * plaintext_check;

    if (record == NULL || plaintext == NULL)
    {
        return HAL_ERROR;
    }

    record_check = cmse_check_address_range((void *)record,sizeof(Vault_Record_t),CMSE_AU_NONSECURE);

    plaintext_check = cmse_check_address_range(
        (void *)plaintext,
        record->payload_length,
        CMSE_AU_NONSECURE
    );

    if (!record_check)
    {
        return HAL_ERROR;
    }

    if (!plaintext_check)
    {
        return HAL_ERROR;
    }

    return Vault_Encrypt_Payload(plaintext, record);
}

__attribute__((cmse_nonsecure_entry))
HAL_StatusTypeDef SECURE_Vault_Decrypt(
    uint8_t *output_plaintext,
    Vault_Record_t *record)
{
    if (output_plaintext == NULL || record == NULL)
    {
        return HAL_ERROR;
    }

    if (!cmse_check_address_range(
            (void *)record,
            sizeof(Vault_Record_t),
            CMSE_AU_NONSECURE))
    {
        return HAL_ERROR;
    }

    if (record->payload_length > VAULT_MAX_DATA_LEN)
    {
        return HAL_ERROR;
    }

    if (!cmse_check_address_range(
            (void *)output_plaintext,
            VAULT_MAX_DATA_LEN,
            CMSE_AU_NONSECURE))
    {
        return HAL_ERROR;
    }

    return Vault_Decrypt(output_plaintext, record);
}


__attribute__((cmse_nonsecure_entry))
int8_t SECURE_Vault_FindNextFreeSlot(void)
{
    return Vault_FindNextFreeSlot();
}


__attribute__((cmse_nonsecure_entry))
HAL_StatusTypeDef SECURE_Vault_readRecord(
    Vault_Record_t *record,
    uint8_t slot_id)
{
    if (record == NULL)
    {
        return HAL_ERROR;
    }

    if (!cmse_check_address_range(
            (void *)record,
            sizeof(Vault_Record_t),
            CMSE_AU_NONSECURE))
    {
        return HAL_ERROR;
    }

    return Vault_readRecord(record, slot_id);
}
