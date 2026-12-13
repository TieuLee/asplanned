package tfplan

// State is the prior_state section of the plan JSON: the state refreshed
// before planning, including data sources read at plan time.
type State struct {
	Values struct {
		RootModule StateModule `json:"root_module"`
	} `json:"values"`
}

// StateModule is one module in a state.
type StateModule struct {
	Resources    []StateResource `json:"resources"`
	ChildModules []StateModule   `json:"child_modules"`
}

// StateResource is one resource or data source instance in a state.
type StateResource struct {
	Address string         `json:"address"`
	Mode    string         `json:"mode"`
	Type    string         `json:"type"`
	Values  map[string]any `json:"values"`
}

// PriorResources calls f for every resource and data source in the prior
// state, in all modules.
func (p *Plan) PriorResources(f func(StateResource)) {
	if p.PriorState == nil {
		return
	}
	var walk func(m StateModule)
	walk = func(m StateModule) {
		for _, r := range m.Resources {
			f(r)
		}
		for _, c := range m.ChildModules {
			walk(c)
		}
	}
	walk(p.PriorState.Values.RootModule)
}
