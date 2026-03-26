;; threshold-accountability-grid

;; Transaction result constants
(define-constant ABSENT_ENTRY_ERROR (err u301))
(define-constant DUPLICATE_ENTRY_ERROR (err u302))
(define-constant INVALID_IDENTIFIER_ERROR (err u303))
(define-constant MAGNITUDE_OUT_OF_BOUNDS (err u304))
(define-constant UNAUTHORIZED_CONTROLLER (err u305))
(define-constant SECTOR_FORMAT_ERROR (err u306))
(define-constant FORBIDDEN_ACTION (err u307))
(define-constant ACCESS_DENIED_ERROR (err u308))
(define-constant INVALID_TOKEN_ERROR (err u309))
(define-constant MALFORMED_ADDRESS_ERROR (err u310))
(define-constant ALREADY_MONITORED_ERROR (err u311))
(define-constant NOT_MONITORED_ERROR (err u312))

;; Controller designation for contract governance
(define-constant PRIME_CONTROLLER tx-sender)

;; Running tally of registered items
(define-data-var total-registry-count uint u0)

;; Access control configuration mapping
(define-map access-control-grid
  { record-id: uint, viewer-principal: principal }
  { 
    access-granted: bool,
    authorized-by: principal,
    grant-block: uint
  }
)

;; Repository for primary record data
(define-map primary-ledger
  { record-id: uint }
  {
    record-identifier: (string-ascii 64),
    controller-principal: principal,
    magnitude-metric: uint,
    registration-block: uint,
    sector-designation: (string-ascii 32),
    supplementary-data: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; Monitor list for controller interests
(define-map monitoring-registry
  { monitor-principal: principal, record-id: uint }
  {
    monitor-start-block: uint,
    last-update-block: uint
  }
)

;; Confirm record presence in ledger
(define-private (record-is-present (record-id uint))
  (is-some (map-get? primary-ledger { record-id: record-id }))
)

;; Validate controller privileges
(define-private (has-controller-rights (record-id uint) (addr principal))
  (match (map-get? primary-ledger { record-id: record-id })
    ledger-data (is-eq (get controller-principal ledger-data) addr)
    false
  )
)

;; Check viewer access rights
(define-private (has-viewer-access (record-id uint) (addr principal))
  (match (map-get? access-control-grid { record-id: record-id, viewer-principal: addr })
    access-data (get access-granted access-data)
    false
  )
)

;; Determine monitoring status
(define-private (is-being-monitored (record-id uint) (addr principal))
  (is-some (map-get? monitoring-registry { monitor-principal: addr, record-id: record-id }))
)

;; Validate individual category tag
(define-private (tag-is-valid (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validate category tag collection
(define-private (tag-collection-valid (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter tag-is-valid tags)) (len tags))
  )
)

;; Principal address validation check
(define-private (principal-address-valid (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Register new record into system
(define-public (create-ledger-entry (identifier (string-ascii 64)) (magnitude uint) (sector (string-ascii 32)) 
                                    (supplementary (string-ascii 128)) (categories (list 10 (string-ascii 32))))
  (let
    (
      (next-record-id (+ (var-get total-registry-count) u1))
    )
    (asserts! (> (len identifier) u0) INVALID_IDENTIFIER_ERROR)
    (asserts! (< (len identifier) u65) INVALID_IDENTIFIER_ERROR)
    (asserts! (> magnitude u0) MAGNITUDE_OUT_OF_BOUNDS)
    (asserts! (< magnitude u1000000000) MAGNITUDE_OUT_OF_BOUNDS)
    (asserts! (> (len sector) u0) SECTOR_FORMAT_ERROR)
    (asserts! (< (len sector) u33) SECTOR_FORMAT_ERROR)
    (asserts! (> (len supplementary) u0) INVALID_IDENTIFIER_ERROR)
    (asserts! (< (len supplementary) u129) INVALID_IDENTIFIER_ERROR)
    (asserts! (tag-collection-valid categories) INVALID_IDENTIFIER_ERROR)

    (map-insert primary-ledger
      { record-id: next-record-id }
      {
        record-identifier: identifier,
        controller-principal: tx-sender,
        magnitude-metric: magnitude,
        registration-block: block-height,
        sector-designation: sector,
        supplementary-data: supplementary,
        category-tags: categories
      }
    )

    (map-insert access-control-grid
      { record-id: next-record-id, viewer-principal: tx-sender }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        grant-block: block-height
      }
    )
    (var-set total-registry-count next-record-id)
    (ok next-record-id)
  )
)

;; Modify existing record attributes
(define-public (modify-ledger-entry (record-id uint) (identifier (string-ascii 64)) (magnitude uint) 
                                    (sector (string-ascii 32)) (supplementary (string-ascii 128)) 
                                    (categories (list 10 (string-ascii 32))))
  (let
    (
      (ledger-data (unwrap! (map-get? primary-ledger { record-id: record-id }) ABSENT_ENTRY_ERROR))
    )
    (asserts! (record-is-present record-id) ABSENT_ENTRY_ERROR)
    (asserts! (is-eq (get controller-principal ledger-data) tx-sender) UNAUTHORIZED_CONTROLLER)
    (asserts! (> (len identifier) u0) INVALID_IDENTIFIER_ERROR)
    (asserts! (< (len identifier) u65) INVALID_IDENTIFIER_ERROR)
    (asserts! (> magnitude u0) MAGNITUDE_OUT_OF_BOUNDS)
    (asserts! (< magnitude u1000000000) MAGNITUDE_OUT_OF_BOUNDS)
    (asserts! (> (len sector) u0) SECTOR_FORMAT_ERROR)
    (asserts! (< (len sector) u33) SECTOR_FORMAT_ERROR)
    (asserts! (> (len supplementary) u0) INVALID_IDENTIFIER_ERROR)
    (asserts! (< (len supplementary) u129) INVALID_IDENTIFIER_ERROR)
    (asserts! (tag-collection-valid categories) INVALID_IDENTIFIER_ERROR)

    (map-set primary-ledger
      { record-id: record-id }
      (merge ledger-data { 
        record-identifier: identifier, 
        magnitude-metric: magnitude, 
        sector-designation: sector, 
        supplementary-data: supplementary, 
        category-tags: categories 
      })
    )
    (ok true)
  )
)

;; Transfer controller authority to new principal
(define-public (reassign-controller (record-id uint) (successor-principal principal))
  (let
    (
      (ledger-data (unwrap! (map-get? primary-ledger { record-id: record-id }) ABSENT_ENTRY_ERROR))
    )
    (asserts! (record-is-present record-id) ABSENT_ENTRY_ERROR)
    (asserts! (has-controller-rights record-id tx-sender) UNAUTHORIZED_CONTROLLER)
    (asserts! (not (is-eq successor-principal tx-sender)) INVALID_TOKEN_ERROR)
    (asserts! (principal-address-valid successor-principal) MALFORMED_ADDRESS_ERROR)

    (map-set primary-ledger
      { record-id: record-id }
      (merge ledger-data { controller-principal: successor-principal })
    )

    (map-set access-control-grid
      { record-id: record-id, viewer-principal: successor-principal }
      {
        access-granted: true,
        authorized-by: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; Emergency controller reassignment by prime authority
(define-public (emergency-controller-override (record-id uint) (successor-principal principal) (justification (string-ascii 64)))
  (let
    (
      (ledger-data (unwrap! (map-get? primary-ledger { record-id: record-id }) ABSENT_ENTRY_ERROR))
    )
    (asserts! (is-eq tx-sender PRIME_CONTROLLER) UNAUTHORIZED_CONTROLLER)
    (asserts! (record-is-present record-id) ABSENT_ENTRY_ERROR)
    (asserts! (principal-address-valid successor-principal) MALFORMED_ADDRESS_ERROR)
    (asserts! (> (len justification) u0) INVALID_IDENTIFIER_ERROR)
    (asserts! (< (len justification) u65) INVALID_IDENTIFIER_ERROR)
    (asserts! (not (is-eq successor-principal (get controller-principal ledger-data))) INVALID_TOKEN_ERROR)

    (map-set primary-ledger
      { record-id: record-id }
      (merge ledger-data { controller-principal: successor-principal })
    )

    (map-set access-control-grid
      { record-id: record-id, viewer-principal: successor-principal }
      {
        access-granted: true,
        authorized-by: PRIME_CONTROLLER,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; Authorize viewer access to record
(define-public (authorize-viewer (record-id uint) (viewer-principal principal))
  (let
    (
      (ledger-data (unwrap! (map-get? primary-ledger { record-id: record-id }) ABSENT_ENTRY_ERROR))
    )
    (asserts! (record-is-present record-id) ABSENT_ENTRY_ERROR)
    (asserts! (has-controller-rights record-id tx-sender) UNAUTHORIZED_CONTROLLER)
    (asserts! (not (is-eq viewer-principal tx-sender)) INVALID_TOKEN_ERROR)

    (map-set access-control-grid
      { record-id: record-id, viewer-principal: viewer-principal }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; Revoke viewer access to record
(define-public (revoke-viewer-authorization (record-id uint) (viewer-principal principal))
  (let
    (
      (ledger-data (unwrap! (map-get? primary-ledger { record-id: record-id }) ABSENT_ENTRY_ERROR))
      (access-data (unwrap! (map-get? access-control-grid { record-id: record-id, viewer-principal: viewer-principal }) UNAUTHORIZED_CONTROLLER))
    )
    (asserts! (record-is-present record-id) ABSENT_ENTRY_ERROR)
    (asserts! (has-controller-rights record-id tx-sender) UNAUTHORIZED_CONTROLLER)
    (asserts! (not (is-eq viewer-principal tx-sender)) INVALID_TOKEN_ERROR)

    (map-delete access-control-grid { record-id: record-id, viewer-principal: viewer-principal })
    (if (is-being-monitored record-id viewer-principal)
      (map-delete monitoring-registry { monitor-principal: viewer-principal, record-id: record-id })
      true
    )
    (ok true)
  )
)

;; Add record to monitoring registry
(define-public (register-monitoring (record-id uint))
  (let
    (
      (ledger-data (unwrap! (map-get? primary-ledger { record-id: record-id }) ABSENT_ENTRY_ERROR))
    )
    (asserts! (record-is-present record-id) ABSENT_ENTRY_ERROR)
    (asserts! (has-viewer-access record-id tx-sender) ACCESS_DENIED_ERROR)
    (asserts! (not (is-being-monitored record-id tx-sender)) ALREADY_MONITORED_ERROR)

    (map-insert monitoring-registry
      { monitor-principal: tx-sender, record-id: record-id }
      {
        monitor-start-block: block-height,
        last-update-block: block-height
      }
    )
    (ok true)
  )
)

;; Verify record data integrity
(define-public (verify-record-integrity (record-id uint))
  (let
    (
      (ledger-data (unwrap! (map-get? primary-ledger { record-id: record-id }) ABSENT_ENTRY_ERROR))
      (controller-access (map-get? access-control-grid { record-id: record-id, viewer-principal: (get controller-principal ledger-data) }))
    )
    (asserts! (record-is-present record-id) ABSENT_ENTRY_ERROR)
    (asserts! (has-controller-rights record-id tx-sender) UNAUTHORIZED_CONTROLLER)

    (asserts! (is-some controller-access) ACCESS_DENIED_ERROR)
    (asserts! (and (> (len (get record-identifier ledger-data)) u0) (< (len (get record-identifier ledger-data)) u65)) INVALID_IDENTIFIER_ERROR)
    (asserts! (and (> (get magnitude-metric ledger-data) u0) (< (get magnitude-metric ledger-data) u1000000000)) MAGNITUDE_OUT_OF_BOUNDS)
    (asserts! (and (> (len (get sector-designation ledger-data)) u0) (< (len (get sector-designation ledger-data)) u33)) SECTOR_FORMAT_ERROR)
    (asserts! (and (> (len (get supplementary-data ledger-data)) u0) (< (len (get supplementary-data ledger-data)) u129)) INVALID_IDENTIFIER_ERROR)
    (asserts! (tag-collection-valid (get category-tags ledger-data)) INVALID_IDENTIFIER_ERROR)

    (ok true)
  )
)

;; Execute authentication verification process
(define-public (authenticate-operation (record-id uint) (verification-token uint) (operation-identifier (string-ascii 32)))
  (let
    (
      (ledger-data (unwrap! (map-get? primary-ledger { record-id: record-id }) ABSENT_ENTRY_ERROR))
      (access-data (unwrap! (map-get? access-control-grid { record-id: record-id, viewer-principal: tx-sender }) ACCESS_DENIED_ERROR))
      (computed-hash (+ record-id block-height (get magnitude-metric ledger-data)))
    )
    (asserts! (record-is-present record-id) ABSENT_ENTRY_ERROR)
    (asserts! (has-viewer-access record-id tx-sender) ACCESS_DENIED_ERROR)
    (asserts! (> (len operation-identifier) u0) INVALID_IDENTIFIER_ERROR)
    (asserts! (< (len operation-identifier) u33) INVALID_IDENTIFIER_ERROR)
    (asserts! (> verification-token u0) INVALID_TOKEN_ERROR)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-token u1000)) INVALID_TOKEN_ERROR)

    (map-set access-control-grid
      { record-id: record-id, viewer-principal: tx-sender }
      (merge access-data { grant-block: block-height })
    )

    (ok computed-hash)
  )
)

;; Log activity for audit purposes
(define-public (log-audit-activity (record-id uint) (activity-category (string-ascii 32)) (activity-description (string-ascii 96)))
  (let
    (
      (ledger-data (unwrap! (map-get? primary-ledger { record-id: record-id }) ABSENT_ENTRY_ERROR))
    )
    (asserts! (record-is-present record-id) ABSENT_ENTRY_ERROR)
    (asserts! (has-viewer-access record-id tx-sender) ACCESS_DENIED_ERROR)
    (asserts! (> (len activity-category) u0) INVALID_IDENTIFIER_ERROR)
    (asserts! (< (len activity-category) u33) INVALID_IDENTIFIER_ERROR)
    (asserts! (> (len activity-description) u0) INVALID_IDENTIFIER_ERROR)
    (asserts! (< (len activity-description) u97) INVALID_IDENTIFIER_ERROR)

    (map-set access-control-grid
      { record-id: record-id, viewer-principal: tx-sender }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        grant-block: block-height
      }
    )

    (ok block-height)
  )
)

