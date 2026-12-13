package awsmap

import (
	"fmt"
	"strings"
)

// Subnet and parameter groups for RDS, ElastiCache and Redshift. They are
// named, free, and widely created by database modules.
func init() {
	register(map[string]mapper{
		"aws_db_subnet_group": {
			create: []string{"rds:CreateDBSubnetGroup", "rds:AddTagsToResource"},
			update: []string{"rds:ModifyDBSubnetGroup", "rds:AddTagsToResource", "rds:RemoveTagsFromResource"},
			delete: []string{"rds:DeleteDBSubnetGroup"},
			arns:   regionalName("rds", "subgrp:", "name", "name_prefix"),
			extra:  reads,
		},
		// Parameters are set with Modify after the group is created, and
		// removing them resets them.
		"aws_db_parameter_group": {
			create: []string{"rds:CreateDBParameterGroup", "rds:ModifyDBParameterGroup", "rds:AddTagsToResource"},
			update: []string{"rds:ModifyDBParameterGroup", "rds:ResetDBParameterGroup", "rds:AddTagsToResource", "rds:RemoveTagsFromResource"},
			delete: []string{"rds:DeleteDBParameterGroup"},
			arns:   regionalName("rds", "pg:", "name", "name_prefix"),
			extra:  reads,
		},
		"aws_rds_cluster_parameter_group": {
			create: []string{"rds:CreateDBClusterParameterGroup", "rds:ModifyDBClusterParameterGroup", "rds:AddTagsToResource"},
			update: []string{"rds:ModifyDBClusterParameterGroup", "rds:ResetDBClusterParameterGroup", "rds:AddTagsToResource", "rds:RemoveTagsFromResource"},
			delete: []string{"rds:DeleteDBClusterParameterGroup"},
			arns:   regionalName("rds", "cluster-pg:", "name", "name_prefix"),
			extra:  reads,
		},
		"aws_db_option_group": {
			create: []string{"rds:CreateOptionGroup", "rds:ModifyOptionGroup", "rds:AddTagsToResource"},
			update: []string{"rds:ModifyOptionGroup", "rds:AddTagsToResource", "rds:RemoveTagsFromResource"},
			delete: []string{"rds:DeleteOptionGroup"},
			arns:   regionalName("rds", "og:", "name", "name_prefix"),
			extra:  reads,
		},
		// ElastiCache keeps these names in lower case.
		"aws_elasticache_subnet_group": {
			create: []string{"elasticache:CreateCacheSubnetGroup", "elasticache:AddTagsToResource"},
			update: []string{"elasticache:ModifyCacheSubnetGroup", "elasticache:AddTagsToResource", "elasticache:RemoveTagsFromResource"},
			delete: []string{"elasticache:DeleteCacheSubnetGroup"},
			arns:   lowerName("elasticache", "subnetgroup:"),
			extra:  reads,
		},
		"aws_elasticache_parameter_group": {
			create: []string{"elasticache:CreateCacheParameterGroup", "elasticache:ModifyCacheParameterGroup", "elasticache:AddTagsToResource"},
			update: []string{"elasticache:ModifyCacheParameterGroup", "elasticache:ResetCacheParameterGroup", "elasticache:AddTagsToResource", "elasticache:RemoveTagsFromResource"},
			delete: []string{"elasticache:DeleteCacheParameterGroup"},
			arns:   lowerName("elasticache", "parametergroup:"),
			extra:  reads,
		},
		"aws_redshift_subnet_group": {
			create: []string{"redshift:CreateClusterSubnetGroup", "redshift:CreateTags"},
			update: []string{"redshift:ModifyClusterSubnetGroup", "redshift:CreateTags", "redshift:DeleteTags"},
			delete: []string{"redshift:DeleteClusterSubnetGroup"},
			arns:   regionalName("redshift", "subnetgroup:", "name", ""),
			extra:  reads,
		},
		"aws_redshift_parameter_group": {
			create: []string{"redshift:CreateClusterParameterGroup", "redshift:ModifyClusterParameterGroup", "redshift:CreateTags"},
			update: []string{"redshift:ModifyClusterParameterGroup", "redshift:ResetClusterParameterGroup", "redshift:CreateTags", "redshift:DeleteTags"},
			delete: []string{"redshift:DeleteClusterParameterGroup"},
			arns:   regionalName("redshift", "parametergroup:", "name", ""),
			extra:  reads,
		},
	})
	registerIDs(map[string]string{
		"aws_db_subnet_group":             "name",
		"aws_db_parameter_group":          "name",
		"aws_rds_cluster_parameter_group": "name",
		"aws_db_option_group":             "name",
		"aws_elasticache_subnet_group":    "name",
		"aws_elasticache_parameter_group": "name",
		"aws_redshift_subnet_group":       "name",
		"aws_redshift_parameter_group":    "name",
	})
}

func lowerName(service, part string) func(ctx) ([]string, error) {
	return func(c ctx) ([]string, error) {
		n, err := c.needSafe("name")
		if err != nil {
			return nil, err
		}
		return []string{fmt.Sprintf("arn:%s:%s:%s:%s:%s%s", c.t.Partition, service, c.t.Region, c.t.Account, part, strings.ToLower(n))}, nil
	}
}
