
// drip_p2p.c

/* 
  Very high loss due to the requirement of receiving two consecutive packets. Can also be because
  of WiFi spectrum contention since im doing it at home.

*/



#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>

#include "app.h"

#include "FreeRTOS.h"
#include "task.h"

#include "radiolink.h"
#include "configblock.h"

#define DEBUG_MODULE "P2P"
#include "debug.h"

#include "keys.h"

#include "queue.h"

#define MESSAGE "hello world"
#define MESSAGE_LENGTH 11
#define MAX_PAYLOAD 60
#define SIGN_FIRST_PACKET 14
#define SIGN_SECOND_PACKET 50
#define SEQ_NUM_LENGTH 2
#define PUBLIC_LENGTH 32
#define PRIVATE_LENGTH 64
#define RECONSTRUCTED_PACKET_LENGTH 111
#define BODY_SIZE 14

#define FULL_SIGN_LENGTH 64
#define VERIFY_QUEUE_LEN 4


uint16_t seq_num = 0;


uint8_t reconstructed_id;
uint16_t first_seq;
char reconstructed_message[MESSAGE_LENGTH];

char reconstructed_body[1+SEQ_NUM_LENGTH+MESSAGE_LENGTH];

uint8_t reconstructed_public[PUBLIC_LENGTH];

uint8_t first_sign[SIGN_FIRST_PACKET];

uint8_t reconstructed_sign[SIGN_FIRST_PACKET+SIGN_SECOND_PACKET];

uint8_t private_key[64];
uint8_t public_key[32];

// Everything that the verifyTask needs
typedef struct {
    uint8_t id;
    uint16_t first_seq;
    char body[BODY_SIZE];
    uint8_t public_key[PUBLIC_LENGTH];
    uint8_t signature[FULL_SIGN_LENGTH];
} VerifyJob_t;

static QueueHandle_t verifyQueue = NULL; // handle 
static StaticQueue_t verifyQueueStruct; 
static uint8_t verifyQueueStorage[VERIFY_QUEUE_LEN * sizeof(VerifyJob_t)]; // place for 4 tasks in queue


// Runs in its own task, calling verify from callback handler 
// caused problems, prob related to stack overflow
// When the queue receives a VerifyJob, it verifies the sign on this task.
static void verifyTask(void *pvParameters)
{
  VerifyJob_t job;
  while (1) {
    if (xQueueReceive(verifyQueue, &job, portMAX_DELAY) == pdPASS) {
      int success = verify(job.signature, job.public_key, job.body, BODY_SIZE);
      if (success == 0) {
        DEBUG_PRINT("ID %u seq %u: Identity Verified.\n\n", job.id, job.first_seq);
        //DEBUG_PRINT("Message: %s", job.body[3]);
      } else {
        DEBUG_PRINT("ID %u seq %u: Identity NOT Verified (code %d).\n\n", job.id, job.first_seq, success);
      }
    }
  }
}


void print_hex(const char *label, const uint8_t *data, size_t len) {
    static const char hex[] = "0123456789abcdef";
    char buf[2 * 64 + 1];
    if (len > 64) len = 64;
    for (size_t i = 0; i < len; i++) {
        buf[2 * i]     = hex[data[i] >> 4];
        buf[2 * i + 1] = hex[data[i] & 0x0f];
    }
    buf[2 * len] = '\0';
    DEBUG_PRINT("%s: %s\n", label, buf);
}


void key_generation()
{
    if (!generate_keys(private_key, public_key)) {
      DEBUG_PRINT("Failed to load or generate persistent keys.\n");
      return;
    }

    DEBUG_PRINT("Persistent keys ready.\n");
}



void p2pcallbackHandler(P2PPacket *p)
{
  
  uint8_t id = p->data[0];

  uint16_t received_seq;
  memcpy(&received_seq, &p->data[1], sizeof(received_seq));


  DEBUG_PRINT("EVERYTHING: ID: %u, packet with SEQ: %u\n\n\n", id, received_seq); 

  // Even, first packet
  if (received_seq % 2 == 0){
    
    // Extract ID (byte 0)
    memcpy(&reconstructed_id, &p->data[0], sizeof(reconstructed_id));

    // Extract sequence number (bytes 1-2)
    memcpy(&first_seq, &p->data[1], sizeof(first_seq));

    // Extract message (bytes 3-13)
    memcpy(reconstructed_message, &p->data[1 + SEQ_NUM_LENGTH], MESSAGE_LENGTH);

    // Extract body (bytes 0-13)
    memcpy(reconstructed_body, &p->data[0], BODY_SIZE);

    memcpy(reconstructed_public, &p->data[1 + SEQ_NUM_LENGTH + MESSAGE_LENGTH], PUBLIC_LENGTH);

    memcpy(first_sign, &p->data[1 + SEQ_NUM_LENGTH + MESSAGE_LENGTH + PUBLIC_LENGTH], SIGN_FIRST_PACKET);

  }
  else if (received_seq == (uint16_t)(first_seq + 1) && id == reconstructed_id){// odd, second packet

    DEBUG_PRINT("Received from drone with ID: %u, packet with SEQ: %u, message: %s.\n", 
        id, received_seq-1, reconstructed_message);
    
    // Reconstruct everything
    memcpy(reconstructed_sign, &first_sign, SIGN_FIRST_PACKET);
    memcpy(&reconstructed_sign[14], &p->data[1+SEQ_NUM_LENGTH], SIGN_SECOND_PACKET);
    
    // Create a VerifyJob, copy everything it needs to run asynchronically
    VerifyJob_t job;
    job.id = id;
    job.first_seq = first_seq;
    memcpy(job.body, reconstructed_body, BODY_SIZE);
    memcpy(job.public_key, reconstructed_public, PUBLIC_LENGTH);
    memcpy(job.signature, first_sign, SIGN_FIRST_PACKET);
    memcpy(&job.signature[SIGN_FIRST_PACKET], &p->data[1 + SEQ_NUM_LENGTH], SIGN_SECOND_PACKET);

    // Queue the verification of the reassembled packet, runs asynchronic.
    if (xQueueSend(verifyQueue, &job, 0) != pdPASS) {
      DEBUG_PRINT("Verify queue full, dropping pair seq %u\n", first_seq);
    }
  
    
    }


  // Parse the data from the other crazyflie and print it
  /*
  uint8_t other_id = p->data[0];
  static char msg[MESSAGE_LENGTH + 1];
  memcpy(&msg, &p->data[1], sizeof(char)*MESSAGE_LENGTH);
  msg[MESSAGE_LENGTH] = 0;
  uint8_t rssi = p->rssi;
  
  DEBUG_PRINT("[RSSI: -%d dBm] Message from CF nr. %d, %s\n", rssi, other_id, msg);
  */
}


// Fragmentation structure:
// First packet 60 bytes:
// 1 byte: ID
// 2 byte: seq number
// 11 byte: Hello world
// 32 byte: Public key
// 14 bytes: 14 from signature

// Second packet:
// 1 byte: ID
// 2 byte: seq number
// 50 bytes: signature

void appMain()
{
  DEBUG_PRINT("Waiting for activation ...\n");

  // Initialize the p2p packet 
  static P2PPacket p_reply_first;
  static P2PPacket p_reply_second;

  p_reply_first.port=0x00;
  p_reply_second.port=0x00;

  // generate keys
  key_generation();
  uint8_t signature[64];
  
  // Get the current address of the crazyflie and obtain
  //   the last two digits and send it as the first byte
  //   of the payload of the first packet
  uint64_t address = configblockGetRadioAddress();
  uint8_t my_id =(uint8_t)((address) & 0x00000000ff);


  //-------------Set static fields of first packet--------------
  uint8_t message[60];
  message[0] = my_id;
    
  char *str="Hello World";
  memcpy(&message[1+SEQ_NUM_LENGTH], str, sizeof(char)*MESSAGE_LENGTH);

  memcpy(&message[1+SEQ_NUM_LENGTH+MESSAGE_LENGTH], public_key, sizeof(char)*32);
  //------------------------------------------------------------
  
  // Id second packet (only static field in second)
  p_reply_second.data[0] = my_id;

  // Initialize verifyQueue
  verifyQueue = xQueueCreateStatic(
      VERIFY_QUEUE_LEN,
      sizeof(VerifyJob_t),
      verifyQueueStorage,
      &verifyQueueStruct
  );

  // Start the verifyTask task. It will run forvever (while(1)) with
  // low priority, only using significant CPU when it receives a VerifyJob
  xTaskCreate(
      verifyTask,
      "verify",
      1024,
      NULL,
      tskIDLE_PRIORITY + 1,
      NULL
  );

  // Register the callback function so that the CF can receive packets as well.
  p2pRegisterCB(p2pcallbackHandler);
  
  // Set the size, which is the amount of bytes the payload with ID and the string 
  p_reply_first.size=sizeof(char)*60;
  p_reply_second.size=sizeof(char)*53;
  
  while(1) {
    // Send a message every 2 seconds
    //   Note: if they are sending at the exact same time, there will be message collisions, 
    //    however since they are sending every 2 seconds, and they are not started up at the same
    //    time and their internal clocks are different, there is not really something to worry about
    
    vTaskDelay(M2T(3000));

    //-----------------------Set dynamic fields of first packet and send-----------------------------
    memcpy(&message[1], &seq_num, sizeof(seq_num));
    seq_num++;
  
    sign(signature, private_key, message, BODY_SIZE);

    // Put first 14 bytes of signature in message, (first packet)
    memcpy(&message[1+MESSAGE_LENGTH+PUBLIC_LENGTH+SEQ_NUM_LENGTH], signature, sizeof(char)*SIGN_FIRST_PACKET);

    // Copy message to first packet
    memcpy(&p_reply_first.data[0], message, sizeof(char)*MAX_PAYLOAD);

    // Send first packet
    radiolinkSendP2PPacketBroadcast(&p_reply_first);
    //------------------------------------------------------------------------------------------------



    //-----------------------Set dynamic field of second packet and send-----------------------------
    memcpy(&p_reply_second.data[1], &seq_num, sizeof(seq_num));
    seq_num++;

    // Remaining 50 bytes of signature
    memcpy(&p_reply_second.data[3], &signature[SIGN_FIRST_PACKET], sizeof(char)*SIGN_SECOND_PACKET);

    vTaskDelay(M2T(300));

    radiolinkSendP2PPacketBroadcast(&p_reply_second);

    //---------------------------------------------------------------------------------------------
  }
}

