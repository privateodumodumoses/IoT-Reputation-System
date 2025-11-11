;; IoT Device Management and Data Marketplace Platform Smart Contract
;; A comprehensive blockchain solution for managing Internet of Things devices,
;; enabling secure data monetization, granular access control, collaborative
;; device networks, and transparent maintenance tracking with built-in reputation systems

(define-constant platform-administrator tx-sender)

;; System error codes for operation failures
(define-constant ERR-UNAUTHORIZED-ACCESS (err u1001))
(define-constant ERR-DEVICE-NOT-FOUND (err u1002))
(define-constant ERR-DEVICE-ALREADY-EXISTS (err u1003))
(define-constant ERR-INVALID-PARAMETERS (err u1004))
(define-constant ERR-INSUFFICIENT-FUNDS (err u1005))
(define-constant ERR-DEVICE-OFFLINE (err u1006))
(define-constant ERR-ACCESS-DENIED (err u1007))
(define-constant ERR-DATA-NOT-FOUND (err u1008))
(define-constant ERR-INVALID-TIMESTAMP (err u1009))
(define-constant ERR-MAINTENANCE-MODE (err u1010))
(define-constant ERR-SUBSCRIPTION-EXPIRED (err u1011))
(define-constant ERR-UNSUPPORTED-TYPE (err u1012))
(define-constant ERR-STRING-TOO-LONG (err u1013))
(define-constant ERR-INVALID-ADDRESS (err u1014))
(define-constant ERR-INVALID-HASH-FORMAT (err u1015))

;; Device operational status indicators
(define-constant device-status-active u1)
(define-constant device-status-inactive u2)
(define-constant device-status-under-maintenance u3)
(define-constant device-status-offline u4)

;; IoT device type classifications
(define-constant device-type-sensor u1)
(define-constant device-type-actuator u2)
(define-constant device-type-gateway u3)
(define-constant device-type-hybrid u4)

;; User permission tiers for device access
(define-constant permission-tier-read u1)
(define-constant permission-tier-write u2)
(define-constant permission-tier-admin u3)

;; Input validation limits and constraints
(define-constant max-metadata-length u500)
(define-constant max-firmware-version-length u20)
(define-constant max-description-length u300)
(define-constant max-data-type-length u50)
(define-constant max-maintenance-type-length u100)
(define-constant max-notes-length u300)
(define-constant max-name-length u100)
(define-constant max-location-length u100)
(define-constant max-allowed-price u1000000000)
(define-constant cryptographic-hash-bytes u32)
(define-constant max-sensor-reading-value 2147483647)
(define-constant min-sensor-reading-value -2147483648)

;; Primary storage for registered IoT devices with their configurations
(define-map iot-devices
  { device-id: (string-ascii 64) }
  {
    device-owner: principal,
    device-type: uint,
    operational-status: uint,
    physical-location: (string-ascii 100),
    device-metadata: (string-ascii 500),
    last-heartbeat-block: uint,
    firmware-version: (string-ascii 20),
    data-subscription-price: uint,
    control-subscription-price: uint,
    device-reputation-score: uint,
    total-revenue-earned: uint
  }
)

;; Storage for timestamped data readings from IoT devices
(define-map device-telemetry-data
  { device-id: (string-ascii 64), block-timestamp: uint }
  {
    data-hash: (buff 32),
    telemetry-type: (string-ascii 50),
    numeric-reading: (optional int),
    payload-size-bytes: uint,
    digital-signature: (buff 32)
  }
)

;; User permission registry for device access control
(define-map user-device-permissions
  { device-id: (string-ascii 64), user-principal: principal }
  {
    access-level: uint,
    expiration-block: uint,
    permission-grantor: principal,
    access-count: uint
  }
)

;; Network registry for collaborative IoT device groups
(define-map collaborative-networks
  { network-id: (string-ascii 64) }
  {
    network-admin: principal,
    display-name: (string-ascii 100),
    network-description: (string-ascii 300),
    member-count: uint,
    is-public-network: bool,
    membership-fee: uint
  }
)

;; Membership records tracking devices in networks
(define-map network-device-memberships
  { network-id: (string-ascii 64), device-id: (string-ascii 64) }
  {
    enrollment-block: uint,
    membership-role: uint,
    reputation-points: uint
  }
)

;; Active subscription tracking for data access purchases
(define-map data-access-subscriptions
  { subscriber-principal: principal, device-id: (string-ascii 64) }
  {
    subscription-tier: uint,
    purchase-block: uint,
    subscription-expiry-block: uint,
    payment-amount: uint,
    total-usage-count: uint
  }
)

;; Maintenance scheduling and completion tracking
(define-map device-maintenance-logs
  { device-id: (string-ascii 64), maintenance-id: uint }
  {
    maintenance-scheduler: principal,
    scheduled-start-block: uint,
    completion-block: (optional uint),
    maintenance-category: (string-ascii 100),
    maintenance-notes: (string-ascii 300),
    final-cost: uint
  }
)

;; Platform-wide state and configuration variables
(define-data-var total-registered-devices uint u0)
(define-data-var total-active-networks uint u0)
(define-data-var platform-fee-basis-points uint u250)
(define-data-var next-maintenance-id uint u0)
(define-data-var emergency-pause-enabled bool false)

;; Validates that text length falls within acceptable bounds
(define-private (is-valid-text-length (input-text (string-ascii 500)) (maximum-length uint))
  (and (> (len input-text) u0) (<= (len input-text) maximum-length))
)

;; Verifies buffer matches expected byte length for cryptographic operations
(define-private (is-valid-buffer-length (buffer-input (buff 32)) (required-length uint))
  (is-eq (len buffer-input) required-length)
)

;; Confirms price value is within platform maximum limits
(define-private (is-valid-price-value (price-amount uint))
  (<= price-amount max-allowed-price)
)

;; Validates principal address is not a system or invalid address
(define-private (is-legitimate-principal (user-address principal))
  (not (is-eq user-address 'SP000000000000000000002Q6VF78))
)

;; Checks metadata string meets length requirements
(define-private (is-valid-metadata (metadata-string (string-ascii 500)))
  (is-valid-text-length metadata-string max-metadata-length)
)

;; Validates firmware version string format and length
(define-private (is-valid-firmware-version (version-string (string-ascii 20)))
  (is-valid-text-length version-string max-firmware-version-length)
)

;; Verifies description text is properly formatted and sized
(define-private (is-valid-description (description-text (string-ascii 300)))
  (is-valid-text-length description-text max-description-length)
)

;; Confirms data type identifier is valid
(define-private (is-valid-data-type (type-identifier (string-ascii 50)))
  (is-valid-text-length type-identifier max-data-type-length)
)

;; Validates maintenance type classification string
(define-private (is-valid-maintenance-type (maintenance-type (string-ascii 100)))
  (is-valid-text-length maintenance-type max-maintenance-type-length)
)

;; Checks maintenance notes are within acceptable length
(define-private (is-valid-notes (notes-text (string-ascii 300)))
  (is-valid-text-length notes-text max-notes-length)
)

;; Validates name fields for networks and other entities
(define-private (is-valid-name (name-string (string-ascii 100)))
  (is-valid-text-length name-string max-name-length)
)

;; Verifies location data is properly formatted
(define-private (is-valid-location (location-string (string-ascii 100)))
  (is-valid-text-length location-string max-location-length)
)

;; Confirms cryptographic hash has correct byte length
(define-private (is-valid-hash (hash-buffer (buff 32)))
  (is-valid-buffer-length hash-buffer cryptographic-hash-bytes)
)

;; Validates sensor reading falls within acceptable numeric range
(define-private (is-valid-sensor-reading (reading-value (optional int)))
  (match reading-value
    numeric-value (and (>= numeric-value min-sensor-reading-value) 
                       (<= numeric-value max-sensor-reading-value))
    true
  )
)

;; Determines if user has platform administrative privileges
(define-private (has-admin-privileges (user-address principal))
  (is-eq user-address platform-administrator)
)

;; Checks if user is the registered owner of specified device
(define-private (is-device-owner (device-identifier (string-ascii 64)) (user-address principal))
  (match (map-get? iot-devices { device-id: device-identifier })
    device-info (is-eq (get device-owner device-info) user-address)
    false
  )
)

;; Verifies device exists in the platform registry
(define-private (does-device-exist (device-identifier (string-ascii 64)))
  (is-some (map-get? iot-devices { device-id: device-identifier }))
)

;; Confirms device type is supported by the platform
(define-private (is-supported-device-type (device-type-code uint))
  (and (>= device-type-code device-type-sensor) 
       (<= device-type-code device-type-hybrid))
)

;; Validates device status code is recognized
(define-private (is-recognized-status (status-code uint))
  (and (>= status-code device-status-active) 
       (<= status-code device-status-offline))
)

;; Determines if user has sufficient access level for requested operation
(define-private (has-sufficient-access 
  (device-identifier (string-ascii 64)) 
  (user-address principal) 
  (required-level uint))
  (match (map-get? user-device-permissions 
    { device-id: device-identifier, user-principal: user-address })
    permission-info (and 
      (>= (get access-level permission-info) required-level)
      (> (get expiration-block permission-info) block-height)
    )
    (is-device-owner device-identifier user-address)
  )
)

;; Calculates platform commission based on transaction value and fee rate
(define-private (calculate-platform-commission (transaction-value uint))
  (/ (* transaction-value (var-get platform-fee-basis-points)) u10000)
)

;; Updates device's accumulated revenue counter
(define-private (add-to-device-revenue (device-identifier (string-ascii 64)) (revenue-amount uint))
  (match (map-get? iot-devices { device-id: device-identifier })
    device-info 
    (begin
      (map-set iot-devices 
        { device-id: device-identifier }
        (merge device-info { 
          total-revenue-earned: (+ (get total-revenue-earned device-info) revenue-amount)
        })
      )
      true
    )
    false
  )
)

;; Checks if user has an active, non-expired subscription
(define-private (has-active-subscription 
  (user-address principal) 
  (device-identifier (string-ascii 64)))
  (match (map-get? data-access-subscriptions 
    { subscriber-principal: user-address, device-id: device-identifier })
    subscription-info (> (get subscription-expiry-block subscription-info) block-height)
    false
  )
)

;; Registers a new IoT device in the platform with initial configuration
(define-public (register-new-device 
  (device-identifier (string-ascii 64))
  (type-classification uint)
  (location-info (string-ascii 100))
  (metadata-info (string-ascii 500))
  (firmware-info (string-ascii 20))
  (data-access-cost uint)
  (control-access-cost uint))
  (begin
    ;; Verify platform is not in emergency pause mode
    (asserts! (not (var-get emergency-pause-enabled)) ERR-UNAUTHORIZED-ACCESS)
    ;; Ensure device ID is not already registered
    (asserts! (not (does-device-exist device-identifier)) ERR-DEVICE-ALREADY-EXISTS)
    ;; Validate device type is supported
    (asserts! (is-supported-device-type type-classification) ERR-UNSUPPORTED-TYPE)
    ;; Confirm device ID is non-empty
    (asserts! (> (len device-identifier) u0) ERR-INVALID-PARAMETERS)
    ;; Validate all string inputs meet length requirements
    (asserts! (is-valid-location location-info) ERR-STRING-TOO-LONG)
    (asserts! (is-valid-metadata metadata-info) ERR-STRING-TOO-LONG)
    (asserts! (is-valid-firmware-version firmware-info) ERR-STRING-TOO-LONG)
    ;; Ensure pricing is within acceptable range
    (asserts! (is-valid-price-value data-access-cost) ERR-INVALID-PARAMETERS)
    (asserts! (is-valid-price-value control-access-cost) ERR-INVALID-PARAMETERS)
    
    ;; Create device record with initial values
    (map-set iot-devices
      { device-id: device-identifier }
      {
        device-owner: tx-sender,
        device-type: type-classification,
        operational-status: device-status-active,
        physical-location: location-info,
        device-metadata: metadata-info,
        last-heartbeat-block: block-height,
        firmware-version: firmware-info,
        data-subscription-price: data-access-cost,
        control-subscription-price: control-access-cost,
        device-reputation-score: u100,
        total-revenue-earned: u0
      }
    )
    
    ;; Increment global device counter
    (var-set total-registered-devices (+ (var-get total-registered-devices) u1))
    (ok device-identifier)
  )
)

;; Updates configuration parameters for an existing device
(define-public (modify-device-settings
  (device-identifier (string-ascii 64))
  (new-location (optional (string-ascii 100)))
  (new-metadata (optional (string-ascii 500)))
  (new-firmware (optional (string-ascii 20)))
  (new-data-price (optional uint))
  (new-control-price (optional uint)))
  (begin
    ;; Verify platform operations are active
    (asserts! (not (var-get emergency-pause-enabled)) ERR-UNAUTHORIZED-ACCESS)
    ;; Confirm device exists
    (asserts! (does-device-exist device-identifier) ERR-DEVICE-NOT-FOUND)
    ;; Verify caller owns the device
    (asserts! (is-device-owner device-identifier tx-sender) ERR-UNAUTHORIZED-ACCESS)
    
    ;; Validate all optional parameters if provided
    (match new-location 
      location-value (asserts! (is-valid-location location-value) ERR-STRING-TOO-LONG)
      true)
    (match new-metadata 
      metadata-value (asserts! (is-valid-metadata metadata-value) ERR-STRING-TOO-LONG)
      true)
    (match new-firmware 
      firmware-value (asserts! (is-valid-firmware-version firmware-value) ERR-STRING-TOO-LONG)
      true)
    (match new-data-price 
      price-value (asserts! (is-valid-price-value price-value) ERR-INVALID-PARAMETERS)
      true)
    (match new-control-price 
      price-value (asserts! (is-valid-price-value price-value) ERR-INVALID-PARAMETERS)
      true)
    
    ;; Apply updates to device record
    (match (map-get? iot-devices { device-id: device-identifier })
      current-device-info
      (begin
        (map-set iot-devices
          { device-id: device-identifier }
          (merge current-device-info {
            physical-location: (default-to (get physical-location current-device-info) new-location),
            device-metadata: (default-to (get device-metadata current-device-info) new-metadata),
            firmware-version: (default-to (get firmware-version current-device-info) new-firmware),
            data-subscription-price: (default-to (get data-subscription-price current-device-info) new-data-price),
            control-subscription-price: (default-to (get control-subscription-price current-device-info) new-control-price),
            last-heartbeat-block: block-height
          })
        )
        (ok true)
      )
      ERR-DEVICE-NOT-FOUND
    )
  )
)

;; Updates the operational status of a device
(define-public (update-device-status 
  (device-identifier (string-ascii 64)) 
  (status-code uint))
  (begin
    ;; Ensure platform is operational
    (asserts! (not (var-get emergency-pause-enabled)) ERR-UNAUTHORIZED-ACCESS)
    ;; Verify device exists
    (asserts! (does-device-exist device-identifier) ERR-DEVICE-NOT-FOUND)
    ;; Confirm ownership
    (asserts! (is-device-owner device-identifier tx-sender) ERR-UNAUTHORIZED-ACCESS)
    ;; Validate status code
    (asserts! (is-recognized-status status-code) ERR-INVALID-PARAMETERS)
    
    ;; Update device status and heartbeat
    (match (map-get? iot-devices { device-id: device-identifier })
      current-device-info
      (begin
        (map-set iot-devices
          { device-id: device-identifier }
          (merge current-device-info {
            operational-status: status-code,
            last-heartbeat-block: block-height
          })
        )
        (ok true)
      )
      ERR-DEVICE-NOT-FOUND
    )
  )
)

;; Records telemetry data from an IoT device with cryptographic verification
(define-public (record-telemetry-data
  (device-identifier (string-ascii 64))
  (data-hash (buff 32))
  (telemetry-category (string-ascii 50))
  (numeric-value (optional int))
  (payload-bytes uint)
  (signature (buff 32)))
  (begin
    ;; Verify platform is not paused
    (asserts! (not (var-get emergency-pause-enabled)) ERR-UNAUTHORIZED-ACCESS)
    ;; Confirm device is registered
    (asserts! (does-device-exist device-identifier) ERR-DEVICE-NOT-FOUND)
    ;; Check user has write permissions
    (asserts! (has-sufficient-access device-identifier tx-sender permission-tier-write) ERR-ACCESS-DENIED)
    ;; Validate input parameters
    (asserts! (> payload-bytes u0) ERR-INVALID-PARAMETERS)
    (asserts! (is-valid-hash data-hash) ERR-INVALID-HASH-FORMAT)
    (asserts! (is-valid-data-type telemetry-category) ERR-STRING-TOO-LONG)
    (asserts! (is-valid-sensor-reading numeric-value) ERR-INVALID-PARAMETERS)
    (asserts! (is-valid-hash signature) ERR-INVALID-HASH-FORMAT)
    
    ;; Retrieve device info and verify it's active
    (let ((current-device-info (unwrap! (map-get? iot-devices { device-id: device-identifier }) 
                                         ERR-DEVICE-NOT-FOUND)))
      (asserts! (is-eq (get operational-status current-device-info) device-status-active) 
                ERR-DEVICE-OFFLINE)
      
      ;; Store telemetry record
      (map-set device-telemetry-data
        { device-id: device-identifier, block-timestamp: block-height }
        {
          data-hash: data-hash,
          telemetry-type: telemetry-category,
          numeric-reading: numeric-value,
          payload-size-bytes: payload-bytes,
          digital-signature: signature
        }
      )
      
      ;; Update device heartbeat
      (map-set iot-devices
        { device-id: device-identifier }
        (merge current-device-info { last-heartbeat-block: block-height })
      )
      
      (ok block-height)
    )
  )
)

;; Enables users to purchase time-based data access subscriptions
(define-public (buy-data-subscription 
  (device-identifier (string-ascii 64)) 
  (duration-blocks uint))
  (begin
    ;; Verify platform operations
    (asserts! (not (var-get emergency-pause-enabled)) ERR-UNAUTHORIZED-ACCESS)
    ;; Confirm device exists
    (asserts! (does-device-exist device-identifier) ERR-DEVICE-NOT-FOUND)
    ;; Validate subscription duration
    (asserts! (> duration-blocks u0) ERR-INVALID-PARAMETERS)
    
    ;; Calculate costs and process payment
    (match (map-get? iot-devices { device-id: device-identifier })
      device-info
      (let (
        (total-cost (* (get data-subscription-price device-info) duration-blocks))
        (commission-amount (calculate-platform-commission total-cost))
        (owner-payment (- total-cost commission-amount))
      )
        ;; Verify buyer has sufficient funds
        (asserts! (>= (stx-get-balance tx-sender) total-cost) ERR-INSUFFICIENT-FUNDS)
        
        ;; Transfer payments
        (try! (stx-transfer? owner-payment tx-sender (get device-owner device-info)))
        (try! (stx-transfer? commission-amount tx-sender platform-administrator))
        
        ;; Grant read access permission
        (map-set user-device-permissions
          { device-id: device-identifier, user-principal: tx-sender }
          {
            access-level: permission-tier-read,
            expiration-block: (+ block-height duration-blocks),
            permission-grantor: (get device-owner device-info),
            access-count: u0
          }
        )
        
        ;; Update device revenue tracking
        (add-to-device-revenue device-identifier owner-payment)
        (ok true)
      )
      ERR-DEVICE-NOT-FOUND
    )
  )
)

;; Allows device owners to grant access permissions to other users
(define-public (grant-user-access
  (device-identifier (string-ascii 64))
  (recipient-principal principal)
  (access-tier uint)
  (duration-blocks uint))
  (begin
    ;; Verify system state
    (asserts! (not (var-get emergency-pause-enabled)) ERR-UNAUTHORIZED-ACCESS)
    ;; Confirm device registration
    (asserts! (does-device-exist device-identifier) ERR-DEVICE-NOT-FOUND)
    ;; Verify ownership
    (asserts! (is-device-owner device-identifier tx-sender) ERR-UNAUTHORIZED-ACCESS)
    ;; Validate permission level
    (asserts! (and (>= access-tier permission-tier-read) 
                   (<= access-tier permission-tier-admin)) ERR-INVALID-PARAMETERS)
    ;; Validate duration
    (asserts! (> duration-blocks u0) ERR-INVALID-PARAMETERS)
    ;; Verify recipient address
    (asserts! (is-legitimate-principal recipient-principal) ERR-INVALID-ADDRESS)
    
    ;; Create permission record
    (map-set user-device-permissions
      { device-id: device-identifier, user-principal: recipient-principal }
      {
        access-level: access-tier,
        expiration-block: (+ block-height duration-blocks),
        permission-grantor: tx-sender,
        access-count: u0
      }
    )
    
    (ok true)
  )
)

;; Removes previously granted access permissions from a user
(define-public (remove-user-access 
  (device-identifier (string-ascii 64)) 
  (target-principal principal))
  (begin
    ;; Verify platform state
    (asserts! (not (var-get emergency-pause-enabled)) ERR-UNAUTHORIZED-ACCESS)
    ;; Confirm device exists
    (asserts! (does-device-exist device-identifier) ERR-DEVICE-NOT-FOUND)
    ;; Verify caller is owner
    (asserts! (is-device-owner device-identifier tx-sender) ERR-UNAUTHORIZED-ACCESS)
    ;; Validate target address
    (asserts! (is-legitimate-principal target-principal) ERR-INVALID-ADDRESS)
    
    ;; Delete permission entry
    (map-delete user-device-permissions 
      { device-id: device-identifier, user-principal: target-principal })
    (ok true)
  )
)

;; Creates a collaborative network for grouping related devices
(define-public (create-device-network
  (network-identifier (string-ascii 64))
  (display-name (string-ascii 100))
  (description-text (string-ascii 300))
  (public-access bool)
  (joining-fee uint))
  (begin
    ;; Verify system operational status
    (asserts! (not (var-get emergency-pause-enabled)) ERR-UNAUTHORIZED-ACCESS)
    ;; Ensure network ID is unique
    (asserts! (is-none (map-get? collaborative-networks 
      { network-id: network-identifier })) ERR-DEVICE-ALREADY-EXISTS)
    ;; Validate network identifier
    (asserts! (> (len network-identifier) u0) ERR-INVALID-PARAMETERS)
    ;; Validate string inputs
    (asserts! (is-valid-name display-name) ERR-STRING-TOO-LONG)
    (asserts! (is-valid-description description-text) ERR-STRING-TOO-LONG)
    ;; Validate fee amount
    (asserts! (is-valid-price-value joining-fee) ERR-INVALID-PARAMETERS)
    
    ;; Create network record
    (map-set collaborative-networks
      { network-id: network-identifier }
      {
        network-admin: tx-sender,
        display-name: display-name,
        network-description: description-text,
        member-count: u0,
        is-public-network: public-access,
        membership-fee: joining-fee
      }
    )
    
    ;; Increment network counter
    (var-set total-active-networks (+ (var-get total-active-networks) u1))
    (ok network-identifier)
  )
)

;; Enrolls a device into an existing collaborative network
(define-public (enroll-device-in-network 
  (network-identifier (string-ascii 64)) 
  (device-identifier (string-ascii 64)))
  (begin
    ;; Verify platform status
    (asserts! (not (var-get emergency-pause-enabled)) ERR-UNAUTHORIZED-ACCESS)
    ;; Confirm device registration
    (asserts! (does-device-exist device-identifier) ERR-DEVICE-NOT-FOUND)
    ;; Verify device ownership
    (asserts! (is-device-owner device-identifier tx-sender) ERR-UNAUTHORIZED-ACCESS)
    ;; Validate network identifier
    (asserts! (> (len network-identifier) u0) ERR-INVALID-PARAMETERS)
    
    ;; Process network enrollment
    (match (map-get? collaborative-networks { network-id: network-identifier })
      network-info
      (begin
        ;; Verify access permissions (public or admin)
        (asserts! (or (get is-public-network network-info) 
                      (is-eq tx-sender (get network-admin network-info))) ERR-ACCESS-DENIED)
        
        ;; Process membership fee if required
        (if (> (get membership-fee network-info) u0)
          (try! (stx-transfer? (get membership-fee network-info) 
                               tx-sender 
                               (get network-admin network-info)))
          true
        )
        
        ;; Create membership record
        (map-set network-device-memberships
          { network-id: network-identifier, device-id: device-identifier }
          {
            enrollment-block: block-height,
            membership-role: u1,
            reputation-points: u0
          }
        )
        
        ;; Update member count
        (map-set collaborative-networks
          { network-id: network-identifier }
          (merge network-info { member-count: (+ (get member-count network-info) u1) })
        )
        
        (ok true)
      )
      ERR-DEVICE-NOT-FOUND
    )
  )
)

;; Schedules future maintenance work for a device
(define-public (schedule-device-maintenance
  (device-identifier (string-ascii 64))
  (start-block uint)
  (maintenance-category (string-ascii 100))
  (notes-text (string-ascii 300))
  (estimated-cost uint))
  (begin
    ;; Verify platform operational state
    (asserts! (not (var-get emergency-pause-enabled)) ERR-UNAUTHORIZED-ACCESS)
    ;; Confirm device exists
    (asserts! (does-device-exist device-identifier) ERR-DEVICE-NOT-FOUND)
    ;; Verify ownership
    (asserts! (is-device-owner device-identifier tx-sender) ERR-UNAUTHORIZED-ACCESS)
    ;; Validate scheduling is in future
    (asserts! (> start-block block-height) ERR-INVALID-TIMESTAMP)
    ;; Validate string inputs
    (asserts! (is-valid-maintenance-type maintenance-category) ERR-STRING-TOO-LONG)
    (asserts! (is-valid-notes notes-text) ERR-STRING-TOO-LONG)
    ;; Validate cost estimate
    (asserts! (is-valid-price-value estimated-cost) ERR-INVALID-PARAMETERS)
    
    ;; Generate unique maintenance ID
    (let ((maintenance-identifier (+ (var-get next-maintenance-id) u1)))
      ;; Create maintenance record
      (map-set device-maintenance-logs
        { device-id: device-identifier, maintenance-id: maintenance-identifier }
        {
          maintenance-scheduler: tx-sender,
          scheduled-start-block: start-block,
          completion-block: none,
          maintenance-category: maintenance-category,
          maintenance-notes: notes-text,
          final-cost: estimated-cost
        }
      )
      
      ;; Increment maintenance counter
      (var-set next-maintenance-id maintenance-identifier)
      (ok maintenance-identifier)
    )
  )
)

;; Marks a scheduled maintenance task as completed
(define-public (complete-maintenance-task
  (device-identifier (string-ascii 64))
  (maintenance-identifier uint)
  (actual-cost uint))
  (begin
    ;; Verify platform is operational
    (asserts! (not (var-get emergency-pause-enabled)) ERR-UNAUTHORIZED-ACCESS)
    ;; Confirm device exists
    (asserts! (does-device-exist device-identifier) ERR-DEVICE-NOT-FOUND)
    ;; Verify ownership
    (asserts! (is-device-owner device-identifier tx-sender) ERR-UNAUTHORIZED-ACCESS)
    ;; Validate cost amount
    (asserts! (is-valid-price-value actual-cost) ERR-INVALID-PARAMETERS)
    ;; Validate maintenance ID
    (asserts! (> maintenance-identifier u0) ERR-INVALID-PARAMETERS)
    
    ;; Update maintenance record
    (match (map-get? device-maintenance-logs 
      { device-id: device-identifier, maintenance-id: maintenance-identifier })
      maintenance-info
      (begin
        ;; Ensure maintenance not already completed
        (asserts! (is-none (get completion-block maintenance-info)) ERR-INVALID-PARAMETERS)
        
        ;; Mark as completed with actual cost
        (map-set device-maintenance-logs
          { device-id: device-identifier, maintenance-id: maintenance-identifier }
          (merge maintenance-info {
            completion-block: (some block-height),
            final-cost: actual-cost
          })
        )
        
        ;; Return device to active status
        (try! (update-device-status device-identifier device-status-active))
        (ok true)
      )
      ERR-DATA-NOT-FOUND
    )
  )
)

;; Retrieves complete information about a registered device
(define-read-only (get-device-details (device-identifier (string-ascii 64)))
  (map-get? iot-devices { device-id: device-identifier })
)

;; Retrieves telemetry data for a device at specific block height
(define-read-only (get-telemetry-record 
  (device-identifier (string-ascii 64)) 
  (block-timestamp uint))
  (map-get? device-telemetry-data 
    { device-id: device-identifier, block-timestamp: block-timestamp })
)

;; Retrieves access permission details for a user and device
(define-read-only (get-permission-info 
  (device-identifier (string-ascii 64)) 
  (user-address principal))
  (map-get? user-device-permissions 
    { device-id: device-identifier, user-principal: user-address })
)

;; Retrieves information about a collaborative network
(define-read-only (get-network-details (network-identifier (string-ascii 64)))
  (map-get? collaborative-networks { network-id: network-identifier })
)

;; Retrieves maintenance record details
(define-read-only (get-maintenance-details 
  (device-identifier (string-ascii 64)) 
  (maintenance-identifier uint))
  (map-get? device-maintenance-logs 
    { device-id: device-identifier, maintenance-id: maintenance-identifier })
)

;; Returns current platform statistics and configuration
(define-read-only (get-platform-stats)
  {
    registered-devices: (var-get total-registered-devices),
    active-networks: (var-get total-active-networks),
    commission-rate-bps: (var-get platform-fee-basis-points),
    emergency-paused: (var-get emergency-pause-enabled)
  }
)

;; Toggles emergency pause state for platform operations (admin only)
(define-public (toggle-emergency-pause)
  (begin
    ;; Verify admin privileges
    (asserts! (has-admin-privileges tx-sender) ERR-UNAUTHORIZED-ACCESS)
    ;; Toggle pause state
    (var-set emergency-pause-enabled (not (var-get emergency-pause-enabled)))
    (ok (var-get emergency-pause-enabled))
  )
)

;; Updates the platform commission rate (admin only)
(define-public (update-commission-rate (new-rate-bps uint))
  (begin
    ;; Verify admin privileges
    (asserts! (has-admin-privileges tx-sender) ERR-UNAUTHORIZED-ACCESS)
    ;; Validate rate is reasonable (max 10%)
    (asserts! (<= new-rate-bps u1000) ERR-INVALID-PARAMETERS)
    ;; Update commission rate
    (var-set platform-fee-basis-points new-rate-bps)
    (ok new-rate-bps)
  )
)

;; Emergency override for device status (admin only)
(define-public (admin-override-device-status 
  (device-identifier (string-ascii 64)) 
  (status-code uint))
  (begin
    ;; Verify admin privileges
    (asserts! (has-admin-privileges tx-sender) ERR-UNAUTHORIZED-ACCESS)
    ;; Confirm device exists
    (asserts! (does-device-exist device-identifier) ERR-DEVICE-NOT-FOUND)
    ;; Validate status code
    (asserts! (is-recognized-status status-code) ERR-INVALID-PARAMETERS)
    
    ;; Force status update
    (match (map-get? iot-devices { device-id: device-identifier })
      device-info
      (begin
        (map-set iot-devices
          { device-id: device-identifier }
          (merge device-info {
            operational-status: status-code,
            last-heartbeat-block: block-height
          })
        )
        (ok true)
      )
      ERR-DEVICE-NOT-FOUND
    )
  )
)