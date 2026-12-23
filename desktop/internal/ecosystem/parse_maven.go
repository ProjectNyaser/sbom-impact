package ecosystem

import (
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type pomProperties map[string]string

func (p *pomProperties) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	props := map[string]string{}
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			var value string
			if err := d.DecodeElement(&value, &t); err != nil {
				return err
			}
			props[t.Name.Local] = strings.TrimSpace(value)
		case xml.EndElement:
			if t.Name == start.Name {
				*p = props
				return nil
			}
		}
	}
	*p = props
	return nil
}

type pomDependency struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
}

type pomProject struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Parent     struct {
		GroupID    string `xml:"groupId"`
		ArtifactID string `xml:"artifactId"`
		Version    string `xml:"version"`
	} `xml:"parent"`
	Properties           pomProperties `xml:"properties"`
	DependencyManagement struct {
		Dependencies []pomDependency `xml:"dependencies>dependency"`
	} `xml:"dependencyManagement"`
	Dependencies []pomDependency `xml:"dependencies>dependency"`
}

var mavenPropRe = regexp.MustCompile(`\$\{([^}]+)\}`)

// parseMaven reads direct dependencies from pom.xml. It resolves ${property}
// placeholders from <properties>, <parent> and project coordinates best-effort
// and fills missing versions from dependencyManagement; it does not resolve
// transitive dependencies or import external BOMs.
func parseMaven(root string) ([]Item, error) {
	path := filepath.Join(root, "pom.xml")
	if !fileExists(path) {
		return nil, fmt.Errorf("未找到 pom.xml")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pom.xml 解析失败：%v", err)
	}
	var pom pomProject
	if err := xml.Unmarshal(raw, &pom); err != nil {
		return nil, fmt.Errorf("pom.xml 解析失败：%v", err)
	}

	props := map[string]string{}
	for k, v := range pom.Properties {
		props[k] = v
	}
	group := strings.TrimSpace(pom.GroupID)
	if group == "" {
		group = strings.TrimSpace(pom.Parent.GroupID)
	}
	version := strings.TrimSpace(pom.Version)
	if version == "" {
		version = strings.TrimSpace(pom.Parent.Version)
	}
	props["project.groupId"] = group
	props["pom.groupId"] = group
	props["project.artifactId"] = strings.TrimSpace(pom.ArtifactID)
	props["pom.artifactId"] = strings.TrimSpace(pom.ArtifactID)
	props["project.version"] = version
	props["pom.version"] = version
	props["version"] = version
	props["project.parent.groupId"] = strings.TrimSpace(pom.Parent.GroupID)
	props["project.parent.version"] = strings.TrimSpace(pom.Parent.Version)
	props["parent.groupId"] = strings.TrimSpace(pom.Parent.GroupID)
	props["parent.version"] = strings.TrimSpace(pom.Parent.Version)

	resolve := func(value string) string {
		value = strings.TrimSpace(value)
		for i := 0; i < 10; i++ {
			next := mavenPropRe.ReplaceAllStringFunc(value, func(match string) string {
				key := strings.TrimSpace(match[2 : len(match)-1])
				if replacement, ok := props[key]; ok && replacement != "" {
					return replacement
				}
				return match
			})
			if next == value {
				break
			}
			value = next
		}
		return value
	}

	managed := map[string]string{}
	for _, dep := range pom.DependencyManagement.Dependencies {
		g := resolve(dep.GroupID)
		a := resolve(dep.ArtifactID)
		v := resolve(dep.Version)
		if g == "" || a == "" || v == "" || strings.Contains(v, "${") {
			continue
		}
		managed[g+":"+a] = v
	}

	components := newCollector()
	for _, dep := range pom.Dependencies {
		g := resolve(dep.GroupID)
		a := resolve(dep.ArtifactID)
		if g == "" {
			g = group
		}
		depVersion := resolve(dep.Version)
		if depVersion == "" {
			depVersion = managed[g+":"+a]
		}
		if g == "" || a == "" || depVersion == "" || strings.Contains(depVersion, "${") {
			continue
		}
		components.add(g+":"+a, depVersion)
	}
	if len(components.order) == 0 {
		return nil, fmt.Errorf("pom.xml 中没有解析到可确定版本的直接依赖")
	}
	return components.list(), nil
}
