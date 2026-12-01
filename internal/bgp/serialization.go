package bgp

import "encoding/json"

// Marshal serializes an inventory to bytes for storage (the MySQL DAO stores this blob
// as the authoritative managed inventory; secrets are part of it and the column must be
// encrypted at rest, like the Python platform's private inventory).
func Marshal(inv *Inventory) ([]byte, error) {
	return json.Marshal(inv)
}

// Parse deserializes an inventory produced by Marshal and validates it, refusing to load
// a corrupt or invariant-violating inventory.
func Parse(data []byte) (*Inventory, error) {
	var inv Inventory
	if err := json.Unmarshal(data, &inv); err != nil {
		return nil, err
	}
	if err := Validate(&inv); err != nil {
		return nil, err
	}
	return &inv, nil
}
