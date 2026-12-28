package learn

import (
	"fmt"
	"io"

	pb "github.com/akitasoftware/akita-ir/go/api_spec"
	"github.com/akitasoftware/akita-libs/spec_util"
	"github.com/pkg/errors"
	"github.com/postmanlabs/postman-insights-agent/printer"
	"gopkg.in/yaml.v2"
)

func parseHTTPBodyYAML(stream io.Reader) (*pb.Data, error) {
	var top interface{}
	decoder := yaml.NewDecoder(stream)
	if err := decoder.Decode(&top); err != nil {
		return nil, errors.Wrapf(err, "couldn't parse YAML")
	}

	// Everything in YAML is a string, so let's be smart about re-interpreting
	// them as numbers and bools.
	return parseElem(top), nil
}

func parseElem(top interface{}) *pb.Data {
	switch typedValue := top.(type) {
	case map[interface{}]interface{}:
		// YAML decoder uses interface{} as map keys, but we only support string
		// keys, so convert all keys to strings.
		m := make(map[string]*pb.Data, len(typedValue))
		for k, v := range typedValue {
			m[fmt.Sprintf("%v", k)] = parseElem(v)
		}
		return &pb.Data{
			Value: &pb.Data_Struct{
				Struct: &pb.Struct{
					Fields: m,
				},
			},
		}
	case map[string]interface{}:
		return &pb.Data{Value: parseDataStruct(typedValue)}
	case []interface{}:
		return &pb.Data{Value: parseDataList(typedValue)}
	case int:
		return &pb.Data{Value: newDataPrimitive(spec_util.NewPrimitiveInt64(int64(typedValue)))}
	case int64:
		return &pb.Data{Value: newDataPrimitive(spec_util.NewPrimitiveInt64(int64(typedValue)))}
	case bool:
		return &pb.Data{Value: newDataPrimitive(spec_util.NewPrimitiveBool(typedValue))}
	case uint64:
		return &pb.Data{Value: newDataPrimitive(spec_util.NewPrimitiveUint64(typedValue))}
	case float64:
		return &pb.Data{Value: newDataPrimitive(spec_util.NewPrimitiveDouble(typedValue))}
	case string:
		return &pb.Data{Value: newDataPrimitive(categorizeString(typedValue))}
	case nil:
		return newDataNone()
	}
	printer.Debugf("Unhandled non-primitive value of type %T, treating as none\n", top)
	return newDataNone()
}

func newDataNone() *pb.Data {
	return &pb.Data{
		Value: &pb.Data_Optional{
			Optional: &pb.Optional{
				Value: &pb.Optional_None{None: &pb.None{}},
			},
		},
	}
}

func parseDataStruct(elems map[string]interface{}) *pb.Data_Struct {
	dataMap := make(map[string]*pb.Data)
	for k, v := range elems {
		dataMap[k] = parseElem(v)
	}
	return &pb.Data_Struct{
		Struct: &pb.Struct{
			Fields: dataMap,
		},
	}
}

func parseDataList(elems []interface{}) *pb.Data_List {
	dataList := []*pb.Data{}
	for _, v := range elems {
		dataList = append(dataList, parseElem(v))
	}
	return &pb.Data_List{
		List: &pb.List{
			Elems: dataList,
		},
	}
}
