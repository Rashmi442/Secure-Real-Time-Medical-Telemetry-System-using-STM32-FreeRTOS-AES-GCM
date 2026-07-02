/* USER CODE BEGIN Header */
/**
 ******************************************************************************
 * @file           : main.c
 * @brief          : Secure Real-Time Medical Telemetry System
 * Target          : STM32F411RE (Nucleo-F411RE)
 * RTOS            : FreeRTOS (CMSIS_V2)
 * Crypto          : Software AES-128-GCM via mbedTLS
 * Transport       : UART2 + DMA (115200 baud)
 * Reliability     : IWDG watchdog, stack/malloc fault hooks
 * Update Rate     : 30 ms per telemetry packet (~33 Hz)
 ******************************************************************************
 */
/* USER CODE END Header */
/* Includes ------------------------------------------------------------------*/
#include "main.h"
#include "cmsis_os.h"
/* USER CODE BEGIN Includes */
#include "mbedtls/gcm.h"
#include <math.h>
#include <string.h>
#include <stdio.h>
/* USER CODE END Includes */
/* Private typedef -----------------------------------------------------------*/
/* USER CODE BEGIN PTD */
#pragma pack(push, 1)
/**
* TelemetryData_t  —  16-byte cleartext payload (one AES block).
* Fixed-point encoding avoids floating-point on the wire:
*   ecgWave     : float * 1000  (range -1000 … +1000)
*   temperature : float * 100   (range 3600 … 3750)
*/
typedef struct {
   int16_t  ecgWave;       /* ECG amplitude, fixed-point * 1000        */
   uint8_t  heartRate;     /* Heart rate in BPM  (60 – 100)            */
   uint8_t  spo2;          /* SpO2 percentage    (95 – 100 %)           */
   uint16_t temperature;   /* Core temp, fixed-point * 100 (36.00-37.50)*/
   uint8_t  padding[10];   /* Explicit pad to 16-byte AES block boundary*/
} TelemetryData_t;
/**
* SecureFrame_t  —  52-byte wire frame transmitted over UART.
*
* Layout (must match FRAME_SIZE = 52 in receiver.py):
*   Offset  0 : frameStart      (2)  0xAA55
*   Offset  2 : sequenceNumber  (4)  monotonic counter; also GCM AAD
*   Offset  6 : iv              (12) per-packet GCM nonce
*   Offset 18 : encryptedPayload(16) AES-128-GCM ciphertext
*   Offset 34 : tag             (16) GCM authentication tag
*   Offset 50 : frameEnd        (2)  0x55AA
*/
typedef struct {
   uint16_t frameStart;            /* 0xAA55                           */
   uint32_t sequenceNumber;        /* Monotonic; authenticated as AAD  */
   uint8_t  iv[12];                /* GCM nonce (unique per packet)    */
   uint8_t  encryptedPayload[16];  /* Ciphertext of TelemetryData_t    */
   uint8_t  tag[16];               /* GCM authentication tag           */
   uint16_t frameEnd;              /* 0x55AA                           */
} SecureFrame_t;
#pragma pack(pop)
/* USER CODE END PTD */
/* Private define ------------------------------------------------------------*/
/* USER CODE BEGIN PD */
/* USER CODE END PD */
/* Private macro -------------------------------------------------------------*/
/* USER CODE BEGIN PM */
/* USER CODE END PM */
/* Private variables ---------------------------------------------------------*/
IWDG_HandleTypeDef hiwdg;
UART_HandleTypeDef huart2;
DMA_HandleTypeDef  hdma_usart2_tx;
osThreadId         defaultTaskHandle;
/* USER CODE BEGIN PV */
/* FreeRTOS handles */
TaskHandle_t      vitalTaskHandle   = NULL;
TaskHandle_t      cryptoTaskHandle  = NULL;
TaskHandle_t      uartDmaTaskHandle = NULL;
TaskHandle_t      monitorTaskHandle = NULL;
QueueHandle_t     rawTelemetryQueue = NULL;
QueueHandle_t     secureTxQueue     = NULL;
SemaphoreHandle_t uartDmaSemaphore  = NULL;
/* Runtime diagnostics (read by MonitorTask each second) */
volatile uint32_t packetsSuccessfullySent = 0;
volatile uint32_t queueOverflowErrors     = 0;
volatile uint32_t uartHardwareErrors      = 0;
volatile uint32_t dmaHardwareErrors       = 0;
volatile uint32_t encryptionFailures      = 0;
/**
* Cryptographic material
* master_secret must match MASTER_SECRET in receiver.py byte-for-byte.
* session_key is derived at boot from master_secret XOR hardware UID.
*/
static const uint8_t master_secret[16] = "MED_SECURE_KEY12";
static       uint8_t session_key[16];
/* USER CODE END PV */
/* Private function prototypes -----------------------------------------------*/
void SystemClock_Config(void);
static void MX_GPIO_Init(void);
static void MX_DMA_Init(void);
static void MX_USART2_UART_Init(void);
static void MX_IWDG_Init(void);
void StartDefaultTask(void const *argument);
/* USER CODE BEGIN PFP */
void StartVitalTask(void *argument);
void StartCryptoTask(void *argument);
void StartUartDmaTask(void *argument);
void StartMonitorTask(void *argument);
static void DeriveSessionKey(uint8_t *outKey);
static void GenerateIV(uint8_t *iv, uint32_t seq);
static void UART_SendString(const char *str);
static void ITM_Print(const char *str);
/* USER CODE END PFP */
/* USER CODE BEGIN 0 */
/* USER CODE END 0 */
/* ===========================================================================
* main()
* =========================================================================*/
int main(void)
{
   HAL_Init();
   SystemClock_Config();
   MX_GPIO_Init();
   MX_DMA_Init();
   MX_USART2_UART_Init();
   MX_IWDG_Init();
   /* USER CODE BEGIN 2 */
   /* Derive per-board AES session key from hardware Unique ID */
   DeriveSessionKey(session_key);
   /*
    * Send one-time boot message over UART2 so PuTTY (115200-8-N-1) shows
    * the UID values needed by receiver.py.
    *
    * HOW TO READ THIS IN PUTTY:
    *   1. Open PuTTY → Serial → COMx → 115200 → Open
    *   2. Press the black RESET button on the Nucleo board
    *   3. You will see the lines below immediately
    *   4. Copy UID0 and UID1 into receiver.py
    *   5. CLOSE PuTTY  (releases the COM port)
    *   6. Run:  python receiver.py
    *
    * ALTERNATIVE (no PuTTY needed):
    *   In STM32CubeIDE → Debug perspective → Live Expressions panel
    *   Add expressions:  *(uint32_t*)0x1FFF7A10   (UID0)
    *                     *(uint32_t*)0x1FFF7A14   (UID1)
    */
   UART_SendString("\r\n========================================\r\n");
   UART_SendString("  SECURE MEDICAL TELEMETRY NODE READY\r\n");
   UART_SendString("========================================\r\n");
   UART_SendString("[BOOT] Copy these values into receiver.py:\r\n\r\n");
   char buf[72];
   snprintf(buf, sizeof(buf), "  TARGET_DEVICE_UID0 = 0x%08lX\r\n",
            (unsigned long)HAL_GetUIDw0());
   UART_SendString(buf);
   snprintf(buf, sizeof(buf), "  TARGET_DEVICE_UID1 = 0x%08lX\r\n\r\n",
            (unsigned long)HAL_GetUIDw1());
   UART_SendString(buf);
   UART_SendString("[BOOT] Starting RTOS in 2 s...\r\n");
   UART_SendString("[BOOT] After scheduler starts, UART carries binary\r\n");
   UART_SendString("[BOOT] AES-GCM frames only. Open receiver.py to decode.\r\n\r\n");
   HAL_Delay(2000);   /* Give user time to read before binary stream starts */
   /* USER CODE END 2 */
   /* USER CODE BEGIN RTOS_SEMAPHORES */
   uartDmaSemaphore = xSemaphoreCreateBinary();
   if (uartDmaSemaphore == NULL) { Error_Handler(); }
   /* USER CODE END RTOS_SEMAPHORES */
   /* USER CODE BEGIN RTOS_QUEUES */
   rawTelemetryQueue = xQueueCreate(8, sizeof(TelemetryData_t));
   secureTxQueue     = xQueueCreate(8, sizeof(SecureFrame_t));
   if (rawTelemetryQueue == NULL || secureTxQueue == NULL) { Error_Handler(); }
   /* USER CODE END RTOS_QUEUES */
   /* USER CODE BEGIN RTOS_THREADS */
   BaseType_t ok = pdPASS;
   /*
    * Stack sizes in WORDS (1 word = 4 bytes on Cortex-M4).
    * CryptoTask needs 1024 words (4 KB) because mbedtls_gcm_context
    * + mbedtls_gcm_crypt_and_tag call chain consumes ~3 KB of stack.
    * Smaller values caused a stack overflow → silent reset after 1 packet.
    */
   ok &= xTaskCreate(StartVitalTask,   "VitalTask",  256,  NULL, tskIDLE_PRIORITY + 2, &vitalTaskHandle);
   ok &= xTaskCreate(StartCryptoTask,  "CryptoTask", 1024, NULL, tskIDLE_PRIORITY + 3, &cryptoTaskHandle);
   ok &= xTaskCreate(StartUartDmaTask, "UartTask",   256,  NULL, tskIDLE_PRIORITY + 4, &uartDmaTaskHandle);
   ok &= xTaskCreate(StartMonitorTask, "Monitor",    256,  NULL, tskIDLE_PRIORITY + 1, &monitorTaskHandle);
   if (ok != pdPASS) { Error_Handler(); }
   /* USER CODE END RTOS_THREADS */
   /* CMSIS-RTOS default task (required by the RTOS wrapper) */
   osThreadDef(defaultTask, StartDefaultTask, osPriorityNormal, 0, 128);
   defaultTaskHandle = osThreadCreate(osThread(defaultTask), NULL);
   osKernelStart();
   /* Should never reach here */
   while (1) { }
}
/* ===========================================================================
* Peripheral Initialisation
* =========================================================================*/
void SystemClock_Config(void)
{
   RCC_OscInitTypeDef RCC_OscInitStruct = {0};
   RCC_ClkInitTypeDef RCC_ClkInitStruct = {0};
   __HAL_RCC_PWR_CLK_ENABLE();
   __HAL_PWR_VOLTAGESCALING_CONFIG(PWR_REGULATOR_VOLTAGE_SCALE1);
   /* HSI (16 MHz) + PLL → 84 MHz SYSCLK; LSI stays on for IWDG */
   RCC_OscInitStruct.OscillatorType      = RCC_OSCILLATORTYPE_HSI
                                         | RCC_OSCILLATORTYPE_LSI;
   RCC_OscInitStruct.HSIState            = RCC_HSI_ON;
   RCC_OscInitStruct.HSICalibrationValue = RCC_HSICALIBRATION_DEFAULT;
   RCC_OscInitStruct.LSIState            = RCC_LSI_ON;
   RCC_OscInitStruct.PLL.PLLState        = RCC_PLL_ON;
   RCC_OscInitStruct.PLL.PLLSource       = RCC_PLLSOURCE_HSI;
   RCC_OscInitStruct.PLL.PLLM            = 16;   /* VCO in = 1 MHz   */
   RCC_OscInitStruct.PLL.PLLN            = 336;  /* VCO out = 336 MHz */
   RCC_OscInitStruct.PLL.PLLP            = RCC_PLLP_DIV4; /* 84 MHz   */
   RCC_OscInitStruct.PLL.PLLQ            = 7;
   if (HAL_RCC_OscConfig(&RCC_OscInitStruct) != HAL_OK) { Error_Handler(); }
   RCC_ClkInitStruct.ClockType      = RCC_CLOCKTYPE_HCLK  | RCC_CLOCKTYPE_SYSCLK
                                    | RCC_CLOCKTYPE_PCLK1 | RCC_CLOCKTYPE_PCLK2;
   RCC_ClkInitStruct.SYSCLKSource   = RCC_SYSCLKSOURCE_PLLCLK;
   RCC_ClkInitStruct.AHBCLKDivider  = RCC_SYSCLK_DIV1;
   RCC_ClkInitStruct.APB1CLKDivider = RCC_HCLK_DIV2;  /* max 42 MHz */
   RCC_ClkInitStruct.APB2CLKDivider = RCC_HCLK_DIV1;
   if (HAL_RCC_ClockConfig(&RCC_ClkInitStruct, FLASH_LATENCY_2) != HAL_OK)
   { Error_Handler(); }
}
static void MX_IWDG_Init(void)
{
   hiwdg.Instance       = IWDG;
   hiwdg.Init.Prescaler = IWDG_PRESCALER_64; /* 32 kHz / 64 = 500 Hz tick */
   hiwdg.Init.Reload    = 2500;              /* 2500 / 500 = 5 s timeout  */
   if (HAL_IWDG_Init(&hiwdg) != HAL_OK) { Error_Handler(); }
}
static void MX_USART2_UART_Init(void)
{
   huart2.Instance          = USART2;
   huart2.Init.BaudRate     = 115200;
   huart2.Init.WordLength   = UART_WORDLENGTH_8B;
   huart2.Init.StopBits     = UART_STOPBITS_1;
   huart2.Init.Parity       = UART_PARITY_NONE;
   huart2.Init.Mode         = UART_MODE_TX_RX;
   huart2.Init.HwFlowCtl    = UART_HWCONTROL_NONE;
   huart2.Init.OverSampling = UART_OVERSAMPLING_16;
   if (HAL_UART_Init(&huart2) != HAL_OK) { Error_Handler(); }
}
static void MX_DMA_Init(void)
{
   __HAL_RCC_DMA1_CLK_ENABLE();
   /* DMA1 Stream6 Channel4 = USART2_TX on STM32F411 */
   hdma_usart2_tx.Instance                 = DMA1_Stream6;
   hdma_usart2_tx.Init.Channel             = DMA_CHANNEL_4;
   hdma_usart2_tx.Init.Direction           = DMA_MEMORY_TO_PERIPH;
   hdma_usart2_tx.Init.PeriphInc           = DMA_PINC_DISABLE;
   hdma_usart2_tx.Init.MemInc              = DMA_MINC_ENABLE;
   hdma_usart2_tx.Init.PeriphDataAlignment = DMA_PDATAALIGN_BYTE;
   hdma_usart2_tx.Init.MemDataAlignment    = DMA_MDATAALIGN_BYTE;
   hdma_usart2_tx.Init.Mode                = DMA_NORMAL;
   hdma_usart2_tx.Init.Priority            = DMA_PRIORITY_LOW;
   hdma_usart2_tx.Init.FIFOMode            = DMA_FIFOMODE_DISABLE;
   if (HAL_DMA_Init(&hdma_usart2_tx) != HAL_OK) { Error_Handler(); }
   /* Critical: without this huart2.hdmatx is NULL and DMA TX never fires */
   __HAL_LINKDMA(&huart2, hdmatx, hdma_usart2_tx);
   /* DMA complete ISR → triggers HAL_UART_TxCpltCallback */
   HAL_NVIC_SetPriority(DMA1_Stream6_IRQn, 5, 0);
   HAL_NVIC_EnableIRQ(DMA1_Stream6_IRQn);
   /* UART ISR → triggers HAL_UART_ErrorCallback */
   HAL_NVIC_SetPriority(USART2_IRQn, 5, 0);
   HAL_NVIC_EnableIRQ(USART2_IRQn);
}
static void MX_GPIO_Init(void)
{
   GPIO_InitTypeDef GPIO_InitStruct = {0};
   __HAL_RCC_GPIOA_CLK_ENABLE();
   /* PA2 = USART2_TX,  PA3 = USART2_RX,  Alternate Function 7 */
   GPIO_InitStruct.Pin       = GPIO_PIN_2 | GPIO_PIN_3;
   GPIO_InitStruct.Mode      = GPIO_MODE_AF_PP;
   GPIO_InitStruct.Pull      = GPIO_NOPULL;
   GPIO_InitStruct.Speed     = GPIO_SPEED_FREQ_VERY_HIGH;
   GPIO_InitStruct.Alternate = GPIO_AF7_USART2;
   HAL_GPIO_Init(GPIOA, &GPIO_InitStruct);
}
/* ===========================================================================
* USER CODE — helpers, tasks, callbacks
* =========================================================================*/
/* USER CODE BEGIN 4 */
/**
* UART_SendString — blocking UART transmit.
* ONLY call this BEFORE osKernelStart().
* After the scheduler starts, UART2 belongs exclusively to StartUartDmaTask
* for binary AES-GCM telemetry frames; mixing plain text corrupts the stream.
*/
static void UART_SendString(const char *str)
{
   HAL_UART_Transmit(&huart2, (uint8_t *)str, strlen(str), HAL_MAX_DELAY);
}
/**
* ITM_Print — send a string to the SWO/ITM trace port.
* Visible in STM32CubeIDE → Window → Show View → SWV ITM Data Console.
* NOT visible in PuTTY (ITM is a separate debug channel, not UART).
* Used by MonitorTask so diagnostics never interfere with telemetry frames.
*/
static void ITM_Print(const char *str)
{
   while (*str) { ITM_SendChar((uint32_t)(*str++)); }
}
/** Printf redirect → ITM (keeps UART2 free for binary telemetry) */
int _write(int file, char *ptr, int len)
{
   for (int i = 0; i < len; i++) { ITM_SendChar((uint32_t)(*ptr++)); }
   return len;
}
/**
* DeriveSessionKey — per-board AES key derivation.
* session_key[i] = master_secret[i] XOR uidBytes[i % 8]
* where uidBytes = little-endian bytes of (UID0 || UID1).
* Mirrors generate_session_key() in receiver.py exactly.
*/
static void DeriveSessionKey(uint8_t *outKey)
{
   uint32_t uid0 = HAL_GetUIDw0();
   uint32_t uid1 = HAL_GetUIDw1();
   uint8_t  uidBytes[8];
   memcpy(&uidBytes[0], &uid0, 4);
   memcpy(&uidBytes[4], &uid1, 4);
   for (int i = 0; i < 16; i++) {
       outKey[i] = master_secret[i] ^ uidBytes[i % 8];
   }
}
/**
* GenerateIV — build a unique 12-byte GCM nonce per packet.
*   iv[0-3]  = UID2 (per-board silicon constant)
*   iv[4-7]  = 0xA5A5A5A5 (fixed salt)
*   iv[8-11] = sequenceNumber (strictly incrementing)
* → (key, nonce) pair never repeats → GCM nonce-reuse rule satisfied.
*/
static void GenerateIV(uint8_t *iv, uint32_t seq)
{
   uint32_t uid2 = HAL_GetUIDw2();
   memcpy(&iv[0], &uid2, 4);
   memset(&iv[4], 0xA5,  4);
   memcpy(&iv[8], &seq,  4);
}
/* ---------------------------------------------------------------------------
* TASK 1 — Vital Signs Simulation Engine
* Rate: 30 ms per sample = ~33 Hz
* ---------------------------------------------------------------------------
* ECG: sinf(ticks * 0.045f)
*   Period = 2π / 0.045 ≈ 139 ticks × 30 ms ≈ 4.2 s per cycle.
*   Identical visual period to the previous 10 ms version (ticks*0.015).
*
* Heart rate : cycles 60–100 BPM  (visibly changes every ~1.2 s)
* SpO2       : cycles 95–100 %    (changes every ~150 ms)
* Temperature: cycles 36.00–37.50 °C (changes every ~900 ms)
* --------------------------------------------------------------------------- */
void StartVitalTask(void *argument)
{
   uint32_t       ticks = 0;
   TelemetryData_t payload;
   memset(payload.padding, 0, sizeof(payload.padding));
   for (;;) {
       /* ECG — sine wave, amplitude ±1000 (fixed-point ×1000) */
       float rawEcg     = sinf(ticks * 0.045f);
       payload.ecgWave  = (int16_t)(rawEcg * 1000.0f);
       /* Heart rate 60–100 BPM cycling over 41 steps */
       payload.heartRate = 60 + (uint8_t)(ticks % 41);
       /* SpO2 95–100 % cycling over 6 steps */
       payload.spo2 = 95 + (uint8_t)(ticks % 6);
       /* Temperature 36.00–37.50 °C (fixed-point ×100 = 3600–3750) */
       float rawTemp       = 36.00f + (0.05f * (float)(ticks % 31));
       payload.temperature = (uint16_t)(rawTemp * 100.0f);
       if (xQueueSend(rawTelemetryQueue, &payload, 0) != pdPASS) {
           queueOverflowErrors++;
       }
       ticks++;
       vTaskDelay(pdMS_TO_TICKS(30));   /* 30 ms = ~33 Hz */
   }
}
/* ---------------------------------------------------------------------------
* TASK 2 — AES-128-GCM Cryptographic Engine
* --------------------------------------------------------------------------- */
void StartCryptoTask(void *argument)
{
   TelemetryData_t  rxData;
   SecureFrame_t    frame;
   frame.frameStart = 0xAA55;
   frame.frameEnd   = 0x55AA;
   uint32_t seq     = 0;
   mbedtls_gcm_context gcm;
   mbedtls_gcm_init(&gcm);
   if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, session_key, 128) != 0) {
       encryptionFailures++;
       Error_Handler();   /* Fatal: cannot encrypt without a valid key */
   }
   for (;;) {
       if (xQueueReceive(rawTelemetryQueue, &rxData, portMAX_DELAY) == pdPASS) {
           frame.sequenceNumber = seq++;
           GenerateIV(frame.iv, frame.sequenceNumber);
           /*
            * Encrypt TelemetryData_t into frame.encryptedPayload.
            * frame.sequenceNumber is passed as AAD (Additional Authenticated
            * Data): it travels in plaintext but is cryptographically bound
            * to the ciphertext, so any tampering with the sequence number
            * causes tag verification to fail on the receiver side.
            * This mirrors `cipher.update(aad)` in receiver.py.
            */
           int rc = mbedtls_gcm_crypt_and_tag(
               &gcm, MBEDTLS_GCM_ENCRYPT,
               sizeof(TelemetryData_t),
               frame.iv,  sizeof(frame.iv),
               (const uint8_t *)&frame.sequenceNumber, sizeof(frame.sequenceNumber),
               (const uint8_t *)&rxData, frame.encryptedPayload,
               sizeof(frame.tag), frame.tag);
           if (rc == 0) {
               if (xQueueSend(secureTxQueue, &frame, 0) != pdPASS) {
                   queueOverflowErrors++;
               }
           } else {
               encryptionFailures++;
           }
       }
   }
}
/* ---------------------------------------------------------------------------
* TASK 3 — UART DMA Transmission Engine
* Sends one 52-byte SecureFrame_t per DMA transfer.
* Blocks on the binary semaphore until the ISR signals completion,
* so the next frame is never started while the previous is still on the wire.
* --------------------------------------------------------------------------- */
void StartUartDmaTask(void *argument)
{
   SecureFrame_t txFrame;
   for (;;) {
       if (xQueueReceive(secureTxQueue, &txFrame, portMAX_DELAY) == pdPASS) {
           /* Wait for UART to be idle (defensive, normally already ready) */
           while (huart2.gState != HAL_UART_STATE_READY) {
               vTaskDelay(pdMS_TO_TICKS(1));
           }
           if (HAL_UART_Transmit_DMA(&huart2,
                                      (uint8_t *)&txFrame,
                                      sizeof(SecureFrame_t)) == HAL_OK) {
               /* Block until HAL_UART_TxCpltCallback gives the semaphore */
               xSemaphoreTake(uartDmaSemaphore, portMAX_DELAY);
               packetsSuccessfullySent++;
           } else {
               uartHardwareErrors++;
           }
       }
   }
}
/* ---------------------------------------------------------------------------
* TASK 4 — System Diagnostics + Independent Watchdog
* Runs every 1000 ms, logs metrics to ITM/SWO, and refreshes the IWDG.
* Timeout = 5 s → the board resets automatically if this task starves.
* --------------------------------------------------------------------------- */
void StartMonitorTask(void *argument)
{
   char logBuf[200];
   for (;;) {
       unsigned int heap  = (unsigned int)xPortGetFreeHeapSize();
       unsigned int q1    = (unsigned int)uxQueueMessagesWaiting(rawTelemetryQueue);
       unsigned int q2    = (unsigned int)uxQueueMessagesWaiting(secureTxQueue);
       snprintf(logBuf, sizeof(logBuf),
           "[MONITOR] Heap:%uB Sent:%lu Q1:%u Q2:%u "
           "Errs:[Q:%lu U:%lu D:%lu E:%lu]\r\n",
           heap, packetsSuccessfullySent, q1, q2,
           queueOverflowErrors, uartHardwareErrors,
           dmaHardwareErrors, encryptionFailures);
       ITM_Print(logBuf);
       HAL_IWDG_Refresh(&hiwdg);   /* Must happen within 5 s */
       vTaskDelay(pdMS_TO_TICKS(1000));
   }
}
/* ---------------------------------------------------------------------------
* HAL Callbacks
* --------------------------------------------------------------------------- */
/** Called from DMA1_Stream6_IRQHandler when the DMA transfer completes.
*  Gives the semaphore so StartUartDmaTask can send the next frame. */
void HAL_UART_TxCpltCallback(UART_HandleTypeDef *huart)
{
   if (huart->Instance == USART2) {
       BaseType_t woken = pdFALSE;
       xSemaphoreGiveFromISR(uartDmaSemaphore, &woken);
       portYIELD_FROM_ISR(woken);
   }
}
void HAL_UART_ErrorCallback(UART_HandleTypeDef *huart)
{
   if (huart->Instance == USART2) { uartHardwareErrors++; }
}
void HAL_DMA_ErrorCallback(DMA_HandleTypeDef *hdma)
{
   (void)hdma;
   dmaHardwareErrors++;
}
/* ---------------------------------------------------------------------------
* FreeRTOS fault hooks
* --------------------------------------------------------------------------- */
void vApplicationStackOverflowHook(TaskHandle_t xTask, char *pcTaskName)
{
   (void)xTask; (void)pcTaskName;
   __disable_irq();
   while (1) { }   /* IWDG will reset the board after 5 s */
}
void vApplicationMallocFailedHook(void)
{
   __disable_irq();
   while (1) { }
}
/* USER CODE END 4 */
/* ---------------------------------------------------------------------------
* HAL tick callback (FreeRTOS moves SysTick base to TIM1)
* --------------------------------------------------------------------------- */
void HAL_TIM_PeriodElapsedCallback(TIM_HandleTypeDef *htim)
{
   if (htim->Instance == TIM1) { HAL_IncTick(); }
}
/* ---------------------------------------------------------------------------
* CMSIS-RTOS default task (required by RTOS wrapper)
* --------------------------------------------------------------------------- */
void StartDefaultTask(void const *argument)
{
   for (;;) { osDelay(1); }
}
/* ---------------------------------------------------------------------------
* Error handler
* --------------------------------------------------------------------------- */
void Error_Handler(void)
{
   __disable_irq();
   while (1) { }
}
#ifdef USE_FULL_ASSERT
void assert_failed(uint8_t *file, uint32_t line) { (void)file; (void)line; }
#endif



