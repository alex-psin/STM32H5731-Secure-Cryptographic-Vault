#include "flash_vault.h"
#include <string.h>
HAL_StatusTypeDef Vault_eraseAll(void){
	FLASH_EraseInitTypeDef EraseInitStruct;
	uint32_t SectorError =0;
	HAL_StatusTypeDef status;
	HAL_FLASH_Unlock();
	EraseInitStruct.Banks=FLASH_BANK_1; //target bank to erase
	EraseInitStruct.NbSectors=1;//the number of sectors we want to delete
	EraseInitStruct.Sector=FLASH_SECTOR_7;
	EraseInitStruct.TypeErase=FLASH_TYPEERASE_SECTORS;
	status=HAL_FLASHEx_Erase(&EraseInitStruct, &SectorError);
	HAL_FLASH_Lock();
	return status;
}

//function for reading the record
HAL_StatusTypeDef Vault_readRecord(Vault_Record_t * vault_record,uint8_t slot_id){
	//check if it is between the limits
	if(slot_id>=VAULT_NUM_SLOTS || vault_record==NULL){
		return HAL_ERROR;
	}
	//calculating the size of the target address
	uint32_t target_address=VAULT_FLASH_START_ADDR+(slot_id*sizeof(* vault_record));
	//copy the memory from flash to ram

	Vault_Record_t *flash_record =
	    (Vault_Record_t *)target_address;

	volatile uint32_t magic_flash = flash_record->magic;
	memcpy(vault_record,(const void *) target_address,sizeof(Vault_Record_t));
	//check if the data is valid using the magic number
	if (vault_record->magic!=RECORD_MAGIC_VALID){
		return HAL_ERROR;
	}else{
		return HAL_OK;
	}
}

//function for writing vault
HAL_StatusTypeDef Vault_writeRecord(Vault_Record_t * vault_record,uint8_t slot_id){
	HAL_StatusTypeDef status;
	if(slot_id>=VAULT_NUM_SLOTS || vault_record==NULL){
		return HAL_ERROR;
	}
	//updating metadata

	vault_record->magic=RECORD_MAGIC_VALID;
	vault_record->slot_id=slot_id;
	//calculating the target address
	uint32_t target_address=VAULT_FLASH_START_ADDR+(slot_id*sizeof(*vault_record));
	//unlock flash
	HAL_FLASH_Unlock();
	//the writing must be in quad words(if the size of vault record is 112 bytes 7 loops will happen
	for(uint32_t offset=0;offset<sizeof(Vault_Record_t);offset+=16){
		volatile uint32_t *src =
		    (uint32_t *)((uint8_t *)vault_record + offset);

		volatile uint32_t flash_addr =
		    target_address + offset;
		status=HAL_FLASH_Program(FLASH_TYPEPROGRAM_QUADWORD, target_address+offset, (uint32_t)vault_record+offset);
		if(status!=HAL_OK){
			return status;
		}
	}
	HAL_FLASH_Lock();
	return status;
}

int8_t Vault_FindNextFreeSlot(void){
	for(int i=0;i<VAULT_NUM_SLOTS;i++){
		uint32_t target_address=VAULT_FLASH_START_ADDR+(i*sizeof(Vault_Record_t));
		//casting to read directly from FLASH memory
		Vault_Record_t *rec=(Vault_Record_t *) target_address;
		//if the magic number is invalid that means that the slot is empty so return this slot
		if(rec->magic!=RECORD_MAGIC_VALID){
			//return the number of the slot which is the slot_id
			return i;
		}
	}//vault is full
	return -1;
}
