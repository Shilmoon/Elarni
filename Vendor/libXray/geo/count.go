package geo

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
)

type geoList struct {
	Codes         []*geoCountryCode `json:"codes,omitempty"`
	CategoryCount int               `json:"categoryCount,omitempty"`
	RuleCount     int               `json:"ruleCount,omitempty"`
}
type geoCountryCode struct {
	Code      string `json:"code,omitempty"`
	RuleCount int    `json:"ruleCount,omitempty"`
}

const (
	geoTypeDomain string = "domain"
	geoTypeIP     string = "ip"
)

// Read geo data and write all codes to text file.
// datDir means the dir which geo dat are in.
// name means the geo dat file name, like "geosite", "geoip"
// geoType must be the value of geoType
func CountGeoData(datDir string, name string, geoType string) error {
	switch geoType {
	case geoTypeDomain:
		if err := countGeoSite(datDir, name); err != nil {
			return err
		}
	case geoTypeIP:
		if err := countGeoIP(datDir, name); err != nil {
			return err
		}
	default:
		return fmt.Errorf("wrong geoType: %s", geoType)
	}
	return nil
}

func countGeoSite(datDir string, name string) error {
	return countGeoFile(datDir, name, "geosite")
}

func countGeoIP(datDir string, name string) error {
	return countGeoFile(datDir, name, "geoip")
}

// countGeoFile reads the file one record at a time (Elarni): decoding a whole list held
// about eight times the file size, and a downloaded original may be far larger than the core's limit.
func countGeoFile(datDir, name, kind string) error {
	file, err := os.Open(filepath.Join(datDir, name+".dat"))
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	records := recordReader{in: bufio.NewReaderSize(file, 64<<10), left: info.Size()}
	var list geoList
	codes := []*geoCountryCode{}
	attributes := map[string]*geoCountryCode{}
	// The index repeats a category's code for each of its attributes, so a small file could ask for a
	// huge one. Each entry is charged its longest JSON form, six bytes for a byte, before it is built.
	left := MaxFileBytes
	fits := func(nameBytes int) bool {
		left -= 6*nameBytes + len(`{"code":"","ruleCount":2147483647},`)
		return left >= 0
	}
	for {
		err := records.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		record, err := records.read()
		if err != nil {
			return err
		}
		code, _ := recordCode(record)
		keys, over := map[string]int{}, !fits(len(code))
		rules, ok := validRecord(kind, record, false, func(key string) {
			if keys[key] == 0 && (over || !fits(len(code)+len("@")+len(key))) {
				over = true
				return
			}
			keys[key]++
		})
		if !ok || over {
			return errInvalid
		}
		for _, key := range slices.Sorted(maps.Keys(keys)) {
			attr := code + "@" + key
			if attributes[attr] == nil {
				attributes[attr] = &geoCountryCode{Code: attr}
				codes = append(codes, attributes[attr])
			}
			attributes[attr].RuleCount += keys[key]
		}
		codes = append(codes, &geoCountryCode{Code: code, RuleCount: rules})
		list.CategoryCount++
		list.RuleCount += rules
	}
	sortCodes(codes)
	list.Codes = codes
	jsonBytes, err := json.Marshal(&list)
	if err != nil {
		return err
	}
	if err := writeSyncedFile(filepath.Join(datDir, name+".json"), jsonBytes); err != nil {
		return fmt.Errorf("%w: %v", errAssetsUnavailable, err)
	}
	return nil
}

func sortCodes(codes []*geoCountryCode) {
	sort.Slice(codes, func(i, j int) bool {
		return codes[i].Code < codes[j].Code
	})
}
