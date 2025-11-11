# IoT Device Management and Data Marketplace Platform

## Overview

A comprehensive blockchain-based solution for managing Internet of Things devices, enabling secure data monetization, granular access control, collaborative device networks, and transparent maintenance tracking with built-in reputation systems.

## Features

### Core Functionality

- **Device Registration and Management**: Register IoT devices with detailed configuration including type, location, firmware version, and operational status
- **Data Monetization**: Enable device owners to monetize their data through subscription-based access
- **Access Control**: Granular permission system with read, write, and admin tiers
- **Collaborative Networks**: Create and manage networks of related IoT devices
- **Maintenance Tracking**: Schedule and track device maintenance with cost estimation
- **Reputation System**: Built-in reputation scoring for devices and network members
- **Revenue Tracking**: Automatic tracking of earnings per device

### Security Features

- Platform-wide emergency pause mechanism
- Cryptographic verification for telemetry data
- Digital signatures for data integrity
- Owner-based access control
- Time-limited permissions and subscriptions

## Device Types

The platform supports four device classifications:

1. **Sensor** (type 1): Data collection devices
2. **Actuator** (type 2): Control and action devices
3. **Gateway** (type 3): Network routing and aggregation devices
4. **Hybrid** (type 4): Combined sensor and actuator functionality

## Device Status

Devices can be in one of four operational states:

1. **Active**: Fully operational and available
2. **Inactive**: Temporarily disabled
3. **Under Maintenance**: Currently being serviced
4. **Offline**: Not communicating with the platform

## Permission Tiers

Three levels of access control:

1. **Read** (tier 1): View device data and telemetry
2. **Write** (tier 2): Submit data and control devices
3. **Admin** (tier 3): Full configuration and management access

## Public Functions

### Device Management

#### register-new-device
Registers a new IoT device on the platform.

**Parameters:**
- `device-identifier`: Unique device ID (max 64 characters)
- `type-classification`: Device type (1-4)
- `location-info`: Physical location (max 100 characters)
- `metadata-info`: Device metadata (max 500 characters)
- `firmware-info`: Firmware version (max 20 characters)
- `data-access-cost`: Price per block for data access
- `control-access-cost`: Price per block for control access

**Returns:** Device identifier on success

#### modify-device-settings
Updates configuration for an existing device. All parameters are optional.

**Parameters:**
- `device-identifier`: Device ID to modify
- `new-location`: Updated location (optional)
- `new-metadata`: Updated metadata (optional)
- `new-firmware`: Updated firmware version (optional)
- `new-data-price`: New data access price (optional)
- `new-control-price`: New control access price (optional)

#### update-device-status
Changes the operational status of a device.

**Parameters:**
- `device-identifier`: Device ID
- `status-code`: New status (1-4)

### Data Management

#### record-telemetry-data
Records sensor data or telemetry from a device with cryptographic verification.

**Parameters:**
- `device-identifier`: Source device ID
- `data-hash`: SHA-256 hash of data (32 bytes)
- `telemetry-category`: Type of data (max 50 characters)
- `numeric-value`: Optional sensor reading (int)
- `payload-bytes`: Size of data payload
- `signature`: Digital signature (32 bytes)

**Returns:** Block height of recording

### Access Control

#### buy-data-subscription
Purchase time-based access to device data.

**Parameters:**
- `device-identifier`: Device to access
- `duration-blocks`: Number of blocks for access

**Payment:** Automatically calculated based on device pricing

#### grant-user-access
Device owner grants access permissions to another user.

**Parameters:**
- `device-identifier`: Device ID
- `recipient-principal`: User to grant access
- `access-tier`: Permission level (1-3)
- `duration-blocks`: Duration of access

#### remove-user-access
Revokes previously granted access permissions.

**Parameters:**
- `device-identifier`: Device ID
- `target-principal`: User to remove

### Network Management

#### create-device-network
Creates a collaborative network for grouping devices.

**Parameters:**
- `network-identifier`: Unique network ID (max 64 characters)
- `display-name`: Network name (max 100 characters)
- `description-text`: Network description (max 300 characters)
- `public-access`: Whether network is publicly joinable
- `joining-fee`: Cost to join network

#### enroll-device-in-network
Adds a device to an existing network.

**Parameters:**
- `network-identifier`: Target network ID
- `device-identifier`: Device to enroll

### Maintenance

#### schedule-device-maintenance
Schedules future maintenance for a device.

**Parameters:**
- `device-identifier`: Device ID
- `start-block`: Block height when maintenance begins
- `maintenance-category`: Type of maintenance (max 100 characters)
- `notes-text`: Maintenance notes (max 300 characters)
- `estimated-cost`: Expected cost

**Returns:** Maintenance ID

#### complete-maintenance-task
Marks scheduled maintenance as completed.

**Parameters:**
- `device-identifier`: Device ID
- `maintenance-identifier`: Maintenance task ID
- `actual-cost`: Final cost of maintenance

### Administrative Functions

#### toggle-emergency-pause
Enables or disables platform-wide emergency pause (admin only).

#### update-commission-rate
Updates the platform commission rate in basis points (admin only).

**Parameters:**
- `new-rate-bps`: New rate (max 1000 = 10%)

#### admin-override-device-status
Emergency override for device status (admin only).

## Read-Only Functions

- `get-device-details`: Retrieve complete device information
- `get-telemetry-record`: Get telemetry data for specific block
- `get-permission-info`: Check user permissions for device
- `get-network-details`: Retrieve network information
- `get-maintenance-details`: Get maintenance record details
- `get-platform-stats`: View platform statistics and configuration

## Error Codes

- `1001`: Unauthorized access
- `1002`: Device not found
- `1003`: Device already exists
- `1004`: Invalid parameters
- `1005`: Insufficient funds
- `1006`: Device offline
- `1007`: Access denied
- `1008`: Data not found
- `1009`: Invalid timestamp
- `1010`: Maintenance mode
- `1011`: Subscription expired
- `1012`: Unsupported device type
- `1013`: String too long
- `1014`: Invalid address
- `1015`: Invalid hash format

## Input Validation Limits

- Device ID: 64 characters
- Metadata: 500 characters
- Firmware version: 20 characters
- Description: 300 characters
- Data type: 50 characters
- Maintenance type: 100 characters
- Notes: 300 characters
- Name: 100 characters
- Location: 100 characters
- Hash buffers: 32 bytes
- Maximum price: 1,000,000,000
- Sensor readings: -2,147,483,648 to 2,147,483,647

## Platform Economics

- Default commission rate: 2.5% (250 basis points)
- Commission calculated on all subscription purchases
- Device owners receive payment minus platform commission
- Network membership fees paid directly to network admin

## Usage Examples

### Registering a Device

```clarity
(contract-call? .iot-platform register-new-device
  "sensor-001"
  u1  ;; sensor type
  "Building A, Floor 3"
  "Temperature and humidity sensor"
  "v1.2.3"
  u100  ;; data access cost per block
  u0    ;; no control access
)
```

### Recording Telemetry

```clarity
(contract-call? .iot-platform record-telemetry-data
  "sensor-001"
  0x1234567890abcdef...  ;; data hash
  "temperature"
  (some 2350)  ;; 23.50 degrees
  u64
  0xfedcba0987654321...  ;; signature
)
```

### Purchasing Data Access

```clarity
(contract-call? .iot-platform buy-data-subscription
  "sensor-001"
  u1440  ;; approximately 10 days
)
```